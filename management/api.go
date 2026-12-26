// Package management provides an authenticated, versioned JSON control plane
// for a single transactional authdns view. Mount one handler per tenant.
//
// A name in a path is one segment. Percent-encode what is special there, such
// as the "/" of the reverse zones of RFC 2317 (0%2F26.2.0.192.in-addr.arpa).
//
// # Resources
//
//   - /v1/zones: GET lists the origins, including refused names.
//   - /v1/zones/{origin}: GET, PUT and DELETE a [Zone]. A PUT replaces the whole
//     document: keep maxAliasHops and validUntil to keep their policy.
//   - /v1/records/{origin}?name=...&type=...: GET, PUT and DELETE one RRset, as
//     {"records": [...]}. A change advances the SOA serial by itself.
//   - /v1/catalogs/{origin}: GET, PUT and DELETE a catalog zone, a [Zone] with
//     Members. The Groups of a member have one array for each TXT record:
//     [["blue"], ["west", "edge"]] is two groups, the second of two strings.
//   - /v1/limits: GET, PUT and DELETE [TrafficLimits], for example
//     {"queries": {"perPrefix": 500}, "responses": {"responses": 20}}. They
//     apply at once and after a restart, until a DELETE.
//   - /v1/signing/{origin}: GET a [Signing], POST a [SigningRequest]. See
//     [SigningOptions].
//   - /v1/keys/{name} and /v1/tsig/{name}: GET, PUT and DELETE a [Reference].
//   - /v1/health: GET the health image, PUT a [Report]. See [HealthOptions]. A
//     report with another algorithmVersion is answered with 409.
//   - /v1/status: GET the revision, the algorithmVersion of the routing and
//     the queries over each limit. Compare the first two across nodes.
//
// A change without If-Match is answered with 428, and one with an ETag that is
// no longer current with 412: read the resource and review the change again.
// Status 409 also reports a zone whose SOA serial did not advance.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/catalogzone"
	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/smart"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Registry stores small documents with CAS. Missing keys start at zero.
// Save must increment the revision even when writing a nil tombstone.
type Registry interface {
	Load(ctx context.Context, key string) ([]byte, uint64, error)
	Save(ctx context.Context, key string, expected uint64, body []byte) error
}

// Options requires authorization on every request, including reads.
// Authorize returns an audit identity, or an empty string to deny access.
type Options struct {
	Health    *HealthOptions
	Signing   *SigningOptions
	Server    *authdns.Server
	Registry  Registry
	Authorize func(*http.Request) string
	// Clock dates health reports and key changes. Nil uses timeshim.Real.
	Clock timeshim.Clock
	// MaxBytes bounds a request body. Zero selects 32 MiB.
	MaxBytes int64
}

// Origin is one element of the zone list.
type Origin struct {
	Origin  string `json:"origin"`
	Refused bool   `json:"refused,omitempty"`
}

// Zone carries master-file lines and optional publication settings. A zone PUT
// with Refused and without records makes the server refuse the name. For a
// catalog PUT, supply either a full catalog as returned by GET or authority
// records and an explicit Members array (empty for an empty catalog).
type Zone struct {
	MaxAliasHops int                  `json:"maxAliasHops,omitempty"`
	Records      []string             `json:"records"`
	Members      []catalogzone.Member `json:"members,omitzero"`
	ValidUntil   time.Time            `json:"validUntil,omitzero"`
	Refused      bool                 `json:"refused,omitempty"`
}

// Reference names an external credential. Private keys and shared secrets
// belong to the configured secret provider. Rotation requires policy activation.
type Reference struct {
	Ref       string `json:"ref"`
	Algorithm string `json:"algorithm"`
}

type api struct {
	Options
	configured TrafficLimits // the server's own limits, used while none are stored
	installed  uint64        // revision of the stored limits in use
	mu         sync.Mutex
}

const (
	zones    = "zones"
	catalogs = "catalogs"
	records  = "records"
	tsig     = "tsig"
	keys     = "keys"
	signing  = "signing"
)

// New returns a handler rooted at /v1. Mutations require a strong If-Match
// containing the exact ETag obtained by reading the resource (including 404).
// New applies the limits stored in Registry to Server, so call it before serving.
// Without stored limits those of the server's Config stay in use.
func New(ctx context.Context, o Options) (http.Handler, error) {
	if o.Authorize == nil || o.Server == nil || o.Registry == nil || o.MaxBytes < 0 {
		return nil, authdns.ErrConfig
	}
	if o.Health != nil && o.Health.Store == nil {
		return nil, authdns.ErrConfig
	}
	if o.Signing != nil {
		if _, err := o.Signing.Timing.Validate(); err != nil {
			return nil, err
		}
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 32 << 20
	}
	o.Clock = timeshim.Or(o.Clock)
	a := &api{Options: o}
	if err := a.restoreLimits(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	actor := a.Authorize(r)
	if actor == "" {
		failure(w, http.StatusForbidden)
		return
	}
	parts := strings.Split(r.URL.EscapedPath(), "/")
	for i, part := range parts {
		plain, err := url.PathUnescape(part)
		if err != nil {
			failure(w, http.StatusBadRequest)
			return
		}
		parts[i] = plain
	}
	if len(parts) < 3 || parts[0] != "" || parts[1] != "v1" {
		failure(w, http.StatusNotFound)
		return
	}
	resource := ""
	if len(parts) == 3 {
		resource = parts[2]
	}
	if resource == "status" && r.Method == http.MethodGet {
		respond(w, struct {
			Revision         uint64  `json:"revision"`
			AlgorithmVersion int     `json:"algorithmVersion"`
			Limited          limited `json:"limited"`
		}{a.Server.Revision(), smart.AlgorithmVersion, limited(a.Server.Stats().Limited)})
		return
	}
	if resource == zones && r.Method == http.MethodGet {
		published, rev := a.Server.Zones()
		list := make([]Origin, len(published))
		for i, zone := range published {
			list[i] = Origin{Origin: zone.Origin, Refused: zone.Refused}
		}
		tag(w, rev)
		respond(w, list)
		return
	}
	if a.Health != nil && resource == "health" {
		a.health(w, r, actor)
		return
	}
	if resource == "limits" {
		if !allow(w, r, http.MethodGet, http.MethodPut, http.MethodDelete) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, a.MaxBytes)
		a.limits(w, r)
		return
	}
	if len(parts) != 4 || parts[3] == "" {
		failure(w, http.StatusNotFound)
		return
	}
	name, err := authdns.Name(parts[3])
	if err != nil {
		failure(w, http.StatusBadRequest)
		return
	}
	methods := []string{http.MethodGet, http.MethodPut, http.MethodDelete}
	if parts[2] == signing {
		methods = []string{http.MethodGet, http.MethodPost}
	}
	if !allow(w, r, methods...) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.MaxBytes)
	switch parts[2] {
	case signing:
		if a.Signing == nil {
			failure(w, http.StatusNotFound)
			return
		}
		a.signing(w, r, name)
	case keys, tsig:
		a.reference(w, r, parts[2], name)
	case zones, catalogs, records:
		a.zone(w, r, parts[2], name, actor)
	default:
		failure(w, http.StatusNotFound)
	}
}

func allow(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	if slices.Contains(methods, r.Method) {
		return true
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	failure(w, http.StatusMethodNotAllowed)
	return false
}

func tag(w http.ResponseWriter, v uint64) string {
	value := `"` + strconv.FormatUint(v, 10) + `"`
	w.Header().Set("ETag", value)
	return value
}

func check(w http.ResponseWriter, r *http.Request, v uint64) bool {
	current := tag(w, v)
	if r.Method == http.MethodGet {
		return true
	}
	if r.Header.Get("If-Match") == "" {
		failure(w, http.StatusPreconditionRequired)
		return false
	}
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != current {
		failure(w, http.StatusPreconditionFailed)
		return false
	}
	return true
}

func failure(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	respond(w, map[string]string{"error": http.StatusText(status)})
}

// explain answers with the text of an error that the client can act on.
func explain(w http.ResponseWriter, status int, err error) {
	w.WriteHeader(status)
	respond(w, map[string]string{"error": err.Error()})
}

func respond(w http.ResponseWriter, v any) {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func finish(w http.ResponseWriter, v uint64, err error) {
	switch {
	case err == nil:
		tag(w, v+1)
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, authdns.ErrRevision):
		w.Header().Del("ETag")
		failure(w, http.StatusPreconditionFailed)
	case errors.Is(err, transfer.ErrSerial):
		failure(w, http.StatusConflict)
	case errors.Is(err, authdns.ErrZone), errors.Is(err, authdns.ErrName), errors.Is(err, transfer.ErrSnapshot), errors.Is(err, catalogzone.ErrCatalog):
		failure(w, http.StatusBadRequest)
	default:
		failure(w, http.StatusInternalServerError)
	}
}

func decode(r *http.Request, target any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return authdns.ErrZone
	}
	return nil
}

func (a *api) zone(w http.ResponseWriter, r *http.Request, kind, name, actor string) {
	z, v, found := a.Server.ZoneInput(name)
	if !check(w, r, v) {
		return
	}
	if !found && (r.Method != http.MethodPut || kind == records) {
		failure(w, http.StatusNotFound)
		return
	}
	if kind == catalogs && found {
		snap, err := transfer.NewSnapshot(name, z.Records)
		if err != nil {
			failure(w, http.StatusConflict)
			return
		}
		if _, err = catalogzone.Parse(snap); err != nil {
			failure(w, http.StatusConflict)
			return
		}
	}
	if kind == records {
		a.rrset(w, r, z, actor, v)
		return
	}
	switch r.Method {
	case http.MethodGet:
		respond(w, document(z))
	case http.MethodDelete:
		finish(w, v, a.Server.Delete(r.Context(), v, actor, name))
	case http.MethodPut:
		var input Zone
		if decode(r, &input) != nil || kind != catalogs && input.Members != nil || kind == catalogs && input.Refused {
			failure(w, http.StatusBadRequest)
			return
		}
		data, err := parse(input.Records, name)
		if err == nil && kind == catalogs {
			var snap *transfer.Snapshot
			if input.Members == nil {
				snap, err = transfer.NewSnapshot(name, data)
				if err == nil {
					_, err = catalogzone.Parse(snap)
				}
			} else {
				snap, err = catalogzone.Build(name, data, input.Members)
				if err == nil {
					data = snap.Records()
				}
			}
		}
		if err != nil || input.MaxAliasHops < 0 {
			failure(w, http.StatusBadRequest)
			return
		}
		finish(w, v, a.Server.Commit(r.Context(), v, actor, authdns.ZoneConfig{Origin: name, Records: data, ValidUntil: input.ValidUntil, MaxAliasHops: input.MaxAliasHops, Refused: input.Refused}))
	}
}

func parse(lines []string, name string) ([]dns.RR, error) {
	return authdns.ParseZone(strings.NewReader(strings.Join(lines, "\n")+"\n"), name, authdns.ImportLimits{})
}

func document(z authdns.ZoneConfig) Zone {
	result := Zone{ValidUntil: z.ValidUntil, MaxAliasHops: z.MaxAliasHops, Refused: z.Refused, Records: make([]string, 0, len(z.Records))}
	for _, rr := range z.Records {
		result.Records = append(result.Records, rr.String())
	}
	return result
}

func (a *api) rrset(w http.ResponseWriter, r *http.Request, z authdns.ZoneConfig, actor string, v uint64) {
	q := r.URL.Query()
	owner, err := authdns.Name(q.Get("name"))
	kind := dns.StringToType[strings.ToUpper(q.Get("type"))]
	if err != nil || !dns.IsSubDomain(z.Origin, owner) || kind == 0 || kind == dns.TypeSOA {
		failure(w, http.StatusBadRequest)
		return
	}
	matches := func(rr dns.RR) bool { return rr.Header().Name == owner && rr.Header().Rrtype == kind }
	var set []dns.RR
	for _, rr := range z.Records {
		if matches(rr) {
			set = append(set, rr)
		}
	}
	if len(set) == 0 && r.Method != http.MethodPut {
		failure(w, http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		respond(w, document(authdns.ZoneConfig{Records: set}))
		return
	}
	z.Records = slices.DeleteFunc(z.Records, matches)
	if r.Method == http.MethodPut {
		var input struct {
			Records []string `json:"records"`
		}
		if decode(r, &input) != nil {
			failure(w, http.StatusBadRequest)
			return
		}
		data, e := parse(input.Records, z.Origin)
		if e != nil || len(data) == 0 || slices.ContainsFunc(data, func(rr dns.RR) bool { return !matches(rr) }) {
			failure(w, http.StatusBadRequest)
			return
		}
		z.Records = append(z.Records, data...)
	}
	for _, rr := range z.Records {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Serial = transfer.NextSerial(soa.Serial)
		}
	}
	finish(w, v, a.Server.Commit(r.Context(), v, actor, z))
}

func validRef(kind string, input Reference) bool {
	if strings.TrimSpace(input.Ref) == "" {
		return false
	}
	if kind == keys {
		id, ok := dns.StringToAlgorithm[strings.ToUpper(input.Algorithm)]
		return ok && dnssec.SupportedAlgorithm(id)
	}
	switch dns.CanonicalName(input.Algorithm) {
	case dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512, dns.HmacSHA1:
		return true
	default:
		return false
	}
}

func (a *api) reference(w http.ResponseWriter, r *http.Request, kind, name string) {
	id := kind + "/" + name
	raw, v, err := a.Registry.Load(r.Context(), id)
	if err != nil {
		failure(w, http.StatusInternalServerError)
		return
	}
	if !check(w, r, v) {
		return
	}
	if raw == nil && r.Method != http.MethodPut {
		failure(w, http.StatusNotFound)
		return
	}
	var ref Reference
	switch r.Method {
	case http.MethodGet:
		if json.Unmarshal(raw, &ref) != nil || !validRef(kind, ref) {
			failure(w, http.StatusInternalServerError)
			return
		}
		respond(w, ref)
		return
	case http.MethodPut:
		if decode(r, &ref) != nil || !validRef(kind, ref) {
			failure(w, http.StatusBadRequest)
			return
		}
		raw, err = json.Marshal(ref)
		if err != nil {
			failure(w, http.StatusInternalServerError)
			return
		}
	case http.MethodDelete:
		raw = nil
	}
	finish(w, v, a.Registry.Save(r.Context(), id, v, raw))
}
