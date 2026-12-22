package management

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

// SigningOptions enables /v1/signing/{origin}, which stores a dnssec.State for
// each zone. The API holds public keys only. The application signs: it reads
// SigningState, for example in authdns.DatabaseOptions.Policy, and opens the
// private handles with State.SignerKeys.
type SigningOptions struct {
	// Changed is called after a new step was stored, so that the application can
	// publish the zone with it. It may be called concurrently and must return
	// promptly. A later observation confirms that the step is in use.
	Changed func(ctx context.Context, origin string, state dnssec.State)
	Timing  dnssec.Timing
}

// Signing is the readable form of a dnssec.State.
type Signing struct {
	// Wait is what the change needs next. Only the answer to an observation has
	// it.
	Wait *SigningWait `json:"wait,omitempty"`
	// Exposure is present while a dropped key still has effects.
	Exposure *SigningExposure `json:"exposure,omitempty"`
	Phase    string           `json:"phase"`
	Keys     []SigningKey     `json:"keys"`
	// Parent lists the DS records that the parent zone should hold.
	Parent []string `json:"parent"`
	// Signals lists the CDS and CDNSKEY records of this step.
	Signals []string `json:"signals"`
	Step    uint64   `json:"step"`
	// Behind is dnssec.Takeover.Behind in the answer to an adoption.
	Behind uint64 `json:"behind,omitempty"`
}

// SigningKey is one published key.
type SigningKey struct {
	DNSKEY string `json:"dnskey"`
	Role   string `json:"role"`
	// Active is the role in the current step.
	Active string `json:"active,omitempty"`
	// Leaving reports that the change in progress removes the key.
	Leaving bool `json:"leaving,omitempty"`
}

// SigningWait is the JSON form of dnssec.Wait.
type SigningWait struct {
	Until time.Time `json:"until,omitzero"`
	For   string    `json:"for"`
}

// SigningExposure is the JSON form of dnssec.Exposure.
type SigningExposure struct {
	FailUntil   time.Time `json:"failUntil,omitzero"`
	MisuseUntil time.Time `json:"misuseUntil,omitzero"`
	Parent      string    `json:"parent"`
	Settled     bool      `json:"settled"`
}

// SigningRequest is the body of a POST. It asks for one of Change, Disable and
// Drop, or only reports an Observation to advance the change in progress.
type SigningRequest struct {
	Observation *SigningObservation `json:"observation,omitempty"`
	// Change lists the complete set of keys that the zone should have.
	Change []SigningKey `json:"change,omitempty"`
	// Drop lists compromised keys. An observation makes the exposure more exact.
	Drop    []SigningDrop `json:"drop,omitempty"`
	Disable bool          `json:"disable,omitempty"`
	// Adopt takes over a zone that is already signed, or replaces an outdated
	// or unreadable state. It lists all published keys with their present
	// roles, including "standby", and is empty if no server signs any more. It
	// needs an observation. See dnssec.State.Adopt.
	Adopt *[]SigningKey `json:"adopt,omitempty"`
}

// SigningDrop is the JSON form of dnssec.Compromise.
type SigningDrop struct {
	KeySetsUntil time.Time   `json:"keySetsUntil,omitzero"`
	Successor    *SigningKey `json:"successor,omitempty"`
	DNSKEY       string      `json:"dnskey"`
}

// SigningObservation is the JSON form of dnssec.Observation.
type SigningObservation struct {
	// At is when the observer collected the answers. Reports can arrive in
	// any order. Without it the time of the request counts, which is right
	// only for an observer that reports at once and one report at a time.
	//
	// A time more than a minute ahead of the clock of this service is
	// refused. The latest At is the present for all waits: a wrong time in
	// the future would end them early and make every correct report late
	// until that time has come. A minute is far more than two synchronized
	// clocks differ and less than any TTL in use. A report can be as old as
	// it likes.
	At time.Time `json:"at,omitzero"`
	// Epoch counts the corrections of the clock that gives At. Once a report
	// had one, every report needs the current one. A report without it
	// belongs to epoch 0 and is late: it can end a confirmation and starts
	// none, so the change makes no progress. An adoption with a lower epoch
	// is refused.
	Epoch uint64 `json:"epoch,omitempty"`
	// Parent has one entry for each server of the parent zone.
	Parent []SigningParent `json:"parent,omitempty"`
	// Applied is the lowest step that any answering server publishes.
	Applied uint64 `json:"applied"`
	// Latest is the highest step that any server publishes. Zero means Applied.
	Latest uint64 `json:"latest,omitempty"`
}

// signingAhead is how far SigningObservation.At may be ahead of the clock
// of the service.
const signingAhead = time.Minute

// SigningParent is the JSON form of dnssec.ParentServer.
type SigningParent struct {
	DS    []string `json:"ds"`
	Known bool     `json:"known"`
}

// SigningState returns the stored key state of a zone and its revision. A zone
// without one has the zero State.
func SigningState(ctx context.Context, registry Registry, origin string) (dnssec.State, uint64, error) {
	var state dnssec.State
	name, err := authdns.Name(origin)
	if err != nil {
		return state, 0, err
	}
	raw, revision, err := registry.Load(ctx, signing+"/"+name)
	if err != nil || raw == nil {
		return state, revision, err
	}
	err = json.Unmarshal(raw, &state)
	return state, revision, err
}

func (a *api) signing(w http.ResponseWriter, r *http.Request, name string) {
	state, revision, err := SigningState(r.Context(), a.Registry, name)
	// A state of another format can only be replaced by an adoption.
	unreadable := errors.Is(err, dnssec.ErrFormat)
	if err != nil && !unreadable {
		failure(w, http.StatusInternalServerError)
		return
	}
	if !check(w, r, revision) {
		return
	}
	now := a.Clock.Now()
	if unreadable && r.Method == http.MethodGet {
		explain(w, http.StatusConflict, err)
		return
	}
	if r.Method == http.MethodGet {
		if revision == 0 {
			failure(w, http.StatusNotFound)
			return
		}
		body, buildErr := signingDocument(state, now, a.Signing.Timing, nil, 0)
		if buildErr != nil {
			failure(w, http.StatusInternalServerError)
			return
		}
		respond(w, body)
		return
	}
	var request SigningRequest
	if decode(r, &request) != nil {
		failure(w, http.StatusBadRequest)
		return
	}
	var next dnssec.State
	var wait *SigningWait
	var takeover dnssec.Takeover
	if unreadable && request.Adopt == nil {
		err = dnssec.ErrFormat
	} else {
		next, wait, takeover, err = request.apply(state, name, now, a.Signing.Timing)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, dnssec.ErrBusy) || errors.Is(err, dnssec.ErrOutdated) || errors.Is(err, dnssec.ErrFormat) {
			status = http.StatusConflict
		}
		explain(w, status, err)
		return
	}
	body, err := signingDocument(next, now, a.Signing.Timing, wait, takeover.Behind)
	if err != nil {
		failure(w, http.StatusInternalServerError)
		return
	}
	raw, err := json.Marshal(next)
	if err == nil {
		err = a.Registry.Save(r.Context(), signing+"/"+name, revision, raw)
	}
	if err != nil {
		finish(w, revision, err)
		return
	}
	if next.Step != state.Step && a.Signing.Changed != nil {
		a.Signing.Changed(r.Context(), name, next)
	}
	tag(w, revision+1)
	respond(w, body)
}

func signingDocument(state dnssec.State, now time.Time, timing dnssec.Timing, wait *SigningWait, behind uint64) (json.RawMessage, error) {
	body, err := describe(state, now, timing)
	if err != nil {
		return nil, err
	}
	body.Wait, body.Behind = wait, behind
	return json.Marshal(body)
}

func describe(state dnssec.State, now time.Time, timing dnssec.Timing) (Signing, error) {
	body := Signing{Step: state.Step, Phase: state.Phase.String(), Keys: make([]SigningKey, len(state.Keys)), Parent: []string{}, Signals: []string{}}
	for i, signer := range state.SignerKeys(func(dns.DNSKEY) crypto.Signer { return nil }) {
		key := &state.Keys[i]
		body.Keys[i] = SigningKey{DNSKEY: signer.DNSKEY.String(), Role: key.Role.String(), Active: signer.Role.String(), Leaving: !key.Target}
	}
	delegation, err := state.ParentDS(0)
	if err != nil {
		return body, err
	}
	for _, record := range delegation {
		body.Parent = append(body.Parent, record.String())
	}
	signals, err := state.Signals(0)
	if err != nil {
		return body, err
	}
	for _, record := range signals {
		body.Signals = append(body.Signals, record.String())
	}
	if len(state.Dropped) != 0 {
		exposure, exposureErr := state.Exposure(now, timing)
		if exposureErr != nil {
			return body, exposureErr
		}
		body.Exposure = &SigningExposure{FailUntil: exposure.FailUntil, MisuseUntil: exposure.MisuseUntil, Parent: exposure.Parent.String(), Settled: exposure.Settled}
	}
	return body, nil
}

func (q SigningRequest) apply(state dnssec.State, origin string, now time.Time, timing dnssec.Timing) (dnssec.State, *SigningWait, dnssec.Takeover, error) {
	var none dnssec.Takeover
	observation := dnssec.Observation{Now: now}
	if q.Observation != nil {
		if !q.Observation.At.IsZero() {
			if q.Observation.At.Sub(now) > signingAhead {
				return state, nil, none, fmt.Errorf("%w: observation is more than %v ahead of the clock of this service", authdns.ErrConfig, signingAhead)
			}
			observation.Now = q.Observation.At
		}
		observation.Epoch = q.Observation.Epoch
		observation.Applied, observation.Latest = q.Observation.Applied, q.Observation.Latest
		for _, server := range q.Observation.Parent {
			records := make([]dns.DS, len(server.DS))
			for i, text := range server.DS {
				record, err := parseRecord[*dns.DS](text, origin)
				if err != nil {
					return state, nil, none, err
				}
				records[i] = *record
			}
			observation.Parent = append(observation.Parent, dnssec.ParentServer{DS: records, Known: server.Known})
		}
	}
	asked := 0
	for _, present := range []bool{len(q.Change) != 0, len(q.Drop) != 0, q.Adopt != nil, q.Disable} {
		if present {
			asked++
		}
	}
	switch {
	case asked > 1 || asked == 0 && q.Observation == nil || q.Observation != nil && asked == 1 && len(q.Drop) == 0 && q.Adopt == nil || q.Observation == nil && q.Adopt != nil:
		return state, nil, none, fmt.Errorf("%w: expected one of change, disable, drop with an optional observation, adopt with an observation, or an observation", authdns.ErrConfig)
	case len(q.Change) != 0:
		keys, err := parseKeys(q.Change, origin)
		if err != nil {
			return state, nil, none, err
		}
		next, err := state.Change(keys)
		return next, nil, none, err
	case q.Adopt != nil:
		keys, err := parseKeys(*q.Adopt, origin)
		if err != nil {
			return state, nil, none, err
		}
		next, takeover, err := state.Adopt(keys, observation, timing)
		return next, nil, takeover, err
	case q.Disable:
		return state.Disable(), nil, none, nil
	case len(q.Drop) != 0:
		compromised := make([]dnssec.Compromise, len(q.Drop))
		for i, item := range q.Drop {
			record, err := parseRecord[*dns.DNSKEY](item.DNSKEY, origin)
			if err != nil {
				return state, nil, none, err
			}
			compromised[i] = dnssec.Compromise{Key: *record, KeySetsUntil: item.KeySetsUntil}
			if item.Successor != nil {
				successor, err := item.Successor.parse(origin)
				if err != nil {
					return state, nil, none, err
				}
				compromised[i].Successor = &successor
			}
		}
		next, _, err := state.Drop(compromised, observation, timing)
		return next, nil, none, err
	default:
		next, wait, err := state.Advance(observation, timing)
		if err != nil {
			return state, nil, none, err
		}
		return next, &SigningWait{For: wait.For.String(), Until: wait.Until}, none, nil
	}
}

func parseKeys(input []SigningKey, origin string) ([]dnssec.Key, error) {
	keys := make([]dnssec.Key, len(input))
	for i := range input {
		key, err := input[i].parse(origin)
		if err != nil {
			return nil, err
		}
		keys[i] = key
	}
	return keys, nil
}

func (k SigningKey) parse(origin string) (dnssec.Key, error) {
	roles := []dnssec.Role{dnssec.Combined, dnssec.KeySigning, dnssec.ZoneSigning, dnssec.Standby}
	i := slices.IndexFunc(roles, func(role dnssec.Role) bool { return role.String() == k.Role })
	if i < 0 {
		return dnssec.Key{}, fmt.Errorf("%w: unknown key role", dnssec.ErrKey)
	}
	record, err := parseRecord[*dns.DNSKEY](k.DNSKEY, origin)
	if err != nil {
		return dnssec.Key{}, err
	}
	return dnssec.Key{DNSKEY: *record, Role: roles[i]}, nil
}

// parseRecord reads one record of the expected type that belongs to origin.
func parseRecord[T dns.RR](text, origin string) (T, error) {
	var none T
	rr, err := dns.NewRR(text)
	if err != nil {
		return none, fmt.Errorf("%w: malformed record", authdns.ErrZone)
	}
	record, ok := rr.(T)
	if !ok {
		return none, fmt.Errorf("%w: unexpected record type", authdns.ErrZone)
	}
	header := record.Header()
	if name, nameErr := authdns.Name(header.Name); nameErr != nil || name != origin || header.Class != dns.ClassINET {
		return none, fmt.Errorf("%w: record of another zone", authdns.ErrZone)
	}
	header.Name = origin
	return record, nil
}
