// Package ddns implements the server side of the dyndns2 HTTP update protocol
// and its common extensions. Authentication, authorization, record ownership,
// rate limits and persistence belong to callers.
package ddns

import (
	"context"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/djylb/authdns/internal/configerr"
)

// Code is a dyndns2 response token, never arbitrary response text.
type Code string

// Protocol response tokens understood by conventional dyndns2 clients.
const (
	Good      Code = "good"
	NoChange  Code = "nochg"
	BadAuth   Code = "badauth"
	NoHost    Code = "nohost"
	NotFQDN   Code = "notfqdn"
	BadAgent  Code = "badagent"
	Abuse     Code = "abuse"
	Temporary Code = "911"
)

// Client is what the embedding program knows about the sender of a request.
type Client struct {
	// Address is the address of the sender, or invalid when it is unknown.
	Address netip.Addr
	// Encrypted reports whether the sender's own connection was encrypted.
	Encrypted bool
}

// Options configures parsing. Its zero value accepts GET and form POST requests
// of at most 4096 bytes of query and form data at /nic/update and /v3/update.
type Options struct {
	// Client identifies the sender. A program behind a proxy or relay decides
	// here which forwarded information it trusts. When nil, the connection's
	// remote address and TLS state are used and forwarding headers are ignored.
	Client func(r *http.Request) Client
	// Paths lists the accepted URL paths.
	Paths []string
	// MaxBytes bounds the query and form data together, and thereby the number
	// of host names. It also bounds the Authorization header.
	MaxBytes int64
	// RequireEncrypted rejects requests that were not encrypted. To decide per
	// credential, leave it off and check Request.Client in the callback.
	RequireEncrypted bool
	// ParameterCredentials accepts the username and password parameters from
	// clients that cannot send an Authorization header, which takes precedence.
	// URLs are often logged; exclude the query string of these paths.
	ParameterCredentials bool
}

// Scheme tells how a request carried its credential.
type Scheme string

// Credential schemes.
const (
	Basic      Scheme = "Basic"
	Bearer     Scheme = "Bearer"
	Parameters Scheme = "Parameters"
)

// Credential is unverified authentication material. Treat Secret as sensitive.
// Callers commonly use a record token as the password and ignore Username.
type Credential struct {
	Scheme   Scheme
	Username string
	Secret   string
}

// State is what a request says about one address family. States report the
// request as it was sent; what to do about them is up to the application. The
// comment of each state recommends a reading.
type State uint8

const (
	// Absent means that no parameter mentions the family. Leave its records
	// alone, unless Request.SenderAddress applies.
	Absent State = iota
	// Blank means an empty item in a list, as in "myip=192.0.2.1,". It comes
	// from a template whose variable had no value. Treat it as Absent.
	Blank
	// Empty means a parameter with an empty value. With Change.PerName it is a
	// wish to delete the records of the family. With Change.Shared only, as in
	// "myip=", older clients ask for the sender's address; treat it as Absent.
	//
	// A plain "myipv6=" is ambiguous. Some services define it as a deletion, and
	// a router template sends the same bytes when it has no IPv6 address. The
	// request holds nothing that tells them apart. Withdraw at most the
	// addresses that the same credential has set before, and keep all others.
	Empty
	// Preserve means the explicit value "preserve". Leave the records alone.
	Preserve
	// Set means that Change.Prefixes replace the records of the family.
	Set
)

// Change is what a request says about one address family of one host name.
type Change struct {
	// Prefixes holds the distinct addresses in request order if State is Set.
	// Each has its full length, except that a single network may stand alone. It
	// replaces only the network part: the application combines it with stored
	// host bits. Host bits that the client sent along are preserved.
	Prefixes []netip.Prefix
	State    State
	// Shared means that the deciding parameter covers both families.
	Shared bool
	// PerName means that the deciding parameter names this host.
	PerName bool
}

// Host is one valid host name and what the request says about its addresses.
type Host struct {
	// Name is lowercase and has a trailing dot.
	Name       string
	IPv4, IPv6 Change
}

// Rejection is a host name that is malformed or has a malformed address.
type Rejection struct {
	// Name is untrusted text from the request.
	Name string
	Code Code
}

// Request is a parsed protocol request; it conveys no permission to write.
// Its slices may share memory and must not be modified.
type Request struct {
	// Hosts are the distinct valid names: those of the hostname parameter in
	// order, then those that only occur in per-name parameters, sorted.
	Hosts []Host
	// Rejected names already have their result and need no action.
	Rejected   []Rejection
	Credential Credential
	Client     Client
	// Offline asks to take the names offline. Addresses are then optional.
	Offline bool
	lines   []line
}

// line is one response line: a valid host, or a code if the name was rejected.
type line struct {
	code Code
	host int
}

// SenderAddress reports whether the request leaves it to the server to use the
// address of the sender for host, and that address. This is recommended if the
// request sets no address for the host, is not Offline, and says nothing about
// the family of the sender. An invalid address with true means that the sender
// is unknown; answer Temporary then.
func (r *Request) SenderAddress(host Host) (netip.Addr, bool) {
	if r.Offline || host.IPv4.State == Set || host.IPv6.State == Set {
		return netip.Addr{}, false
	}
	address := r.Client.Address
	switch {
	case !validAddress(address):
		return netip.Addr{}, host.IPv4.open() && host.IPv6.open()
	case address.Is4():
		return address, host.IPv4.open()
	default:
		return address, host.IPv6.open()
	}
}

// open reports whether the family has no instruction of its own.
func (c Change) open() bool {
	return c.State == Absent || c.State == Blank || c.State == Empty && c.Shared && !c.PerName
}

// Result is the outcome for one host after the application has authorized and
// committed the update. Addresses replaces the requested addresses in the
// response when set.
type Result struct {
	Code      Code
	Addresses []netip.Addr
}

// ApplyFunc authorizes and applies one request as a whole, so that all its hosts
// can be committed together. It returns one result per entry of Request.Hosts,
// in the same order. It must verify that the credential permits exactly those
// names and families; parsing never grants authority.
type ApplyFunc func(context.Context, Request) []Result

type configError string

func (e configError) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig.
func (e configError) Is(target error) bool { return target == configerr.ErrInvalid }

// ErrConfig reports invalid options or an absent application callback.
const ErrConfig configError = "ddns: invalid configuration"

// Handler implements the HTTP dyndns2 endpoint. It creates no listener or
// background goroutine. Configure TLS, request deadlines and an outer rate limit
// in the application's HTTP server.
type Handler struct {
	apply   ApplyFunc
	options Options
}

// NewHandler constructs a handler without granting any update authority.
func NewHandler(options Options, apply ApplyFunc) (*Handler, error) {
	options, err := normalize(options)
	if err != nil {
		return nil, err
	}
	if apply == nil {
		return nil, fmt.Errorf("%w: missing update callback", ErrConfig)
	}
	options.Paths = slices.Clone(options.Paths)
	return &Handler{options: options, apply: apply}, nil
}

func normalize(options Options) (Options, error) {
	if len(options.Paths) == 0 {
		options.Paths = []string{"/nic/update", "/v3/update"}
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = 4096
	}
	if options.Client == nil {
		options.Client = connectionClient
	}
	if options.MaxBytes < 1 || slices.ContainsFunc(options.Paths, func(path string) bool {
		return !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\r\n")
	}) {
		return Options{}, ErrConfig
	}
	return options, nil
}

func connectionClient(r *http.Request) Client {
	client := Client{Encrypted: r.TLS != nil}
	if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		client.Address = peer.Addr()
	}
	return client
}

// Parse validates request syntax and extracts credentials without checking them.
// The empty Code denotes success. Any other code rejects the request as a whole.
// A malformed host name or address only moves the names it applies to into
// Request.Rejected. Obsolete and unknown parameters are ignored.
//
// IPv4 addresses come from myip, myipv4 or ip, and IPv6 addresses from myipv6,
// ipv6, myip or ip. The first parameter that says something about the family
// decides. Any of them can be limited to one or more hosts, as in
// "myipv4:nas.example.com=192.0.2.4"; that precedes the general ones and adds
// the host to the request.
func Parse(r *http.Request, options Options) (Request, Code) {
	options, err := normalize(options)
	if err != nil || r == nil || r.URL == nil {
		return Request{}, BadAgent
	}
	if !slices.Contains(options.Paths, r.URL.Path) || r.URL.RawPath != "" {
		return Request{}, BadAgent
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return Request{}, BadAgent
	}
	client := options.Client(r)
	client.Address = client.Address.Unmap()
	if options.RequireEncrypted && !client.Encrypted {
		return Request{}, BadAgent
	}
	inHeader := len(r.Header.Values("Authorization")) != 0
	if !inHeader && !options.ParameterCredentials {
		return Request{}, BadAuth
	}
	values, ok := parameters(r, options.MaxBytes)
	if !ok {
		return Request{}, BadAgent
	}
	request := Request{Client: client}
	if inHeader {
		request.Credential, ok = headerCredential(r, options.MaxBytes)
	} else {
		request.Credential, ok = parameterCredential(values)
	}
	if !ok {
		return Request{}, BadAuth
	}
	if request.Offline, ok = parseOffline(values); !ok {
		return Request{}, BadAgent
	}
	return request, request.parseHosts(values)
}

func headerCredential(r *http.Request, limit int64) (Credential, bool) {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || int64(len(headers[0])) > limit {
		return Credential{}, false
	}
	if username, secret, ok := r.BasicAuth(); ok {
		return credential(Basic, username, secret)
	}
	parts := strings.Fields(headers[0])
	if len(parts) == 2 && strings.EqualFold(parts[0], string(Bearer)) {
		return credential(Bearer, "", parts[1])
	}
	return Credential{}, false
}

func parameterCredential(values url.Values) (Credential, bool) {
	username, ok := single(values, "username")
	if !ok {
		return Credential{}, false
	}
	secret, ok := single(values, "password")
	if !ok {
		return Credential{}, false
	}
	return credential(Parameters, username, secret)
}

func credential(scheme Scheme, username, secret string) (Credential, bool) {
	if secret == "" || strings.ContainsAny(username+secret, "\x00\r\n") {
		return Credential{}, false
	}
	return Credential{Scheme: scheme, Username: username, Secret: secret}, true
}

func parameters(r *http.Request, limit int64) (url.Values, bool) {
	limit -= int64(len(r.URL.RawQuery))
	if limit < 0 {
		return nil, false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	if r.Method != http.MethodPost {
		return values, true
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.Body == nil {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, min(limit, math.MaxInt64-1)+1))
	if err != nil || int64(len(body)) > limit {
		return nil, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	for key, list := range form {
		values[key] = append(values[key], list...)
	}
	return values, true
}

// single returns the only value of a parameter, or "" if it is absent.
// Repeating one that takes part in the update is ambiguous.
func single(values url.Values, key string) (value string, ok bool) {
	switch list := values[key]; len(list) {
	case 0:
		return "", true
	case 1:
		return list[0], true
	default:
		return "", false
	}
}

// parameter is one address parameter. A shared one holds both families.
type parameter struct {
	name   string
	shared bool
}

// The address parameters of each family in order of precedence. All of them
// accept a host suffix.
var (
	parameters4 = []parameter{{name: "myip", shared: true}, {name: "myipv4"}, {name: "ip", shared: true}}
	parameters6 = []parameter{{name: "myipv6"}, {name: "ipv6"}, {name: "myip", shared: true}, {name: "ip", shared: true}}
)

func isAddressParameter(name string) bool {
	match := func(p parameter) bool { return p.name == name }
	return slices.ContainsFunc(parameters4, match) || slices.ContainsFunc(parameters6, match)
}

// reading is what one group of parameters says about both families.
type reading struct {
	v4, v6   Change
	ok4, ok6 bool
}

func read(values url.Values, perName bool) reading {
	var out reading
	out.v4, out.ok4 = findChange(values, parameters4, true, perName)
	out.v6, out.ok6 = findChange(values, parameters6, false, perName)
	return out
}

// findChange returns what the first parameter that mentions a family says.
func findChange(values url.Values, parameters []parameter, ipv4, perName bool) (Change, bool) {
	for _, p := range parameters {
		list := values[p.name]
		if len(list) == 0 {
			continue
		}
		if len(list) > 1 {
			return Change{}, false
		}
		change, ok := parseChange(list[0], ipv4, p.shared)
		if !ok {
			return Change{}, false
		}
		if change.State != Absent {
			change.Shared, change.PerName = p.shared, perName
			return change, true
		}
	}
	return Change{}, true
}

// parseChange reads one value for one family. It is Absent if a shared value
// only has addresses of the other family. An address together with "preserve",
// or a network together with another address, is contradictory.
func parseChange(value string, ipv4, shared bool) (Change, bool) {
	if strings.TrimSpace(value) == "" {
		return Change{State: Empty}, true
	}
	var change Change
	var preserve, blank, network bool
	seen := make(map[netip.Prefix]struct{})
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			blank = true
			continue
		}
		if strings.EqualFold(item, "preserve") {
			preserve = true
			continue
		}
		prefix, ok := parsePrefix(item)
		if !ok {
			return Change{}, false
		}
		if prefix.Addr().Is4() != ipv4 {
			if !shared {
				return Change{}, false
			}
			continue
		}
		if _, exists := seen[prefix]; !exists {
			seen[prefix] = struct{}{}
			network = network || !prefix.IsSingleIP()
			change.Prefixes = append(change.Prefixes, prefix)
		}
	}
	switch {
	case len(change.Prefixes) != 0:
		change.State = Set
		return change, !preserve && (!network || len(change.Prefixes) == 1)
	case preserve:
		change.State = Preserve
	case blank:
		change.State = Blank
	}
	return change, true
}

// parseHosts fills Hosts, Rejected and lines. Each distinct name gets one entry,
// and each name of the hostname parameter one response line.
func (r *Request) parseHosts(values url.Values) Code {
	value, ok := single(values, "hostname")
	if !ok {
		return BadAgent
	}
	names := hostItems(value)
	overrides := make(map[string]url.Values)
	for key, list := range values {
		name, suffix, found := strings.Cut(key, ":")
		if !found || !isAddressParameter(name) {
			continue
		}
		for _, host := range hostItems(suffix) {
			if overrides[host] == nil {
				overrides[host] = make(url.Values)
			}
			overrides[host][name] = append(overrides[host][name], list...)
		}
	}
	var added []string
	for host := range overrides {
		if !slices.Contains(names, host) {
			added = append(added, host)
		}
	}
	slices.Sort(added)
	names = append(names, added...)
	if len(names) == 0 {
		return NotFQDN
	}
	general := read(values, false)
	known := make(map[string]line, len(names))
	for _, name := range names {
		entry, exists := known[name]
		if !exists {
			entry = r.addHost(name, general, overrides[name])
			known[name] = entry
		}
		r.lines = append(r.lines, entry)
	}
	return ""
}

// hostItems splits a list of host names, skips empty items and normalizes the
// others without checking them.
func hostItems(value string) []string {
	var out []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, strings.ToLower(strings.TrimSuffix(item, ".")))
		}
	}
	return out
}

func (r *Request) addHost(name string, general reading, own url.Values) line {
	code := Code("")
	host := Host{Name: name + "."}
	if !validHostname(name) {
		code = NotFQDN
	} else {
		override := read(own, true)
		var ok4, ok6 bool
		host.IPv4, ok4 = override.v4, override.ok4
		if ok4 && host.IPv4.State == Absent {
			host.IPv4, ok4 = general.v4, general.ok4
		}
		host.IPv6, ok6 = override.v6, override.ok6
		if ok6 && host.IPv6.State == Absent {
			host.IPv6, ok6 = general.v6, general.ok6
		}
		if !ok4 || !ok6 {
			code = BadAgent
		}
	}
	if code != "" {
		r.Rejected = append(r.Rejected, Rejection{Name: name, Code: code})
		return line{code: code}
	}
	r.Hosts = append(r.Hosts, host)
	return line{host: len(r.Hosts) - 1}
}

func validHostname(name string) bool {
	if len(name) == 0 || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for i, label := range strings.Split(name, ".") {
		if label == "*" && i == 0 {
			continue
		}
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

func parseOffline(values url.Values) (offline, ok bool) {
	value, ok := single(values, "offline")
	if !ok {
		return false, false
	}
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "", "NO", "NOCHG":
		return false, true
	case "YES":
		return true, true
	default:
		return false, false
	}
}

func parsePrefix(value string) (netip.Prefix, bool) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		return prefix, err == nil && prefix.Bits() > 0 && !prefix.Addr().Is4In6() && validAddress(prefix.Addr())
	}
	address, err := netip.ParseAddr(value)
	if err != nil || !validAddress(address.Unmap()) {
		return netip.Prefix{}, false
	}
	return hostPrefix(address.Unmap()), true
}

func hostPrefix(address netip.Addr) netip.Prefix {
	return netip.PrefixFrom(address, address.BitLen())
}

func validAddress(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
}

// ServeHTTP parses one bounded request and writes one result line per host name.
// It invokes the callback once, unless no name is valid. A request that is
// malformed as a whole gets a single line.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	request, code := Parse(r, h.options)
	lines, denied := []string{string(code)}, code == BadAuth
	if code == "" {
		lines, denied = h.respond(r.Context(), request)
	}
	if denied {
		w.Header().Set("WWW-Authenticate", `Basic realm="authdns"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return
	}
}

// respond applies the valid hosts and returns the response lines. It reports
// whether the credential was refused for all of these hosts.
func (h *Handler) respond(ctx context.Context, request Request) (lines []string, denied bool) {
	var results []Result
	if len(request.Hosts) != 0 {
		results = h.apply(ctx, request)
	}
	lines = make([]string, len(request.lines))
	for i, entry := range request.lines {
		switch {
		case entry.code != "":
			lines[i] = string(entry.code)
		case len(results) != len(request.Hosts):
			lines[i] = string(Temporary)
		default:
			lines[i] = render(results[entry.host], request.requested(request.Hosts[entry.host]))
		}
	}
	accepted := func(result Result) bool { return result.Code != BadAuth }
	denied = len(results) != 0 && len(results) == len(request.Hosts) && !slices.ContainsFunc(results, accepted)
	return lines, denied
}

// requested returns the addresses asked for in response form.
func (r *Request) requested(host Host) []string {
	if address, ok := r.SenderAddress(host); ok && address.IsValid() {
		return []string{address.String()}
	}
	var out []string
	for _, change := range [2]Change{host.IPv4, host.IPv6} {
		for _, prefix := range change.Prefixes {
			if prefix.IsSingleIP() {
				out = append(out, prefix.Addr().String())
			} else {
				out = append(out, prefix.String())
			}
		}
	}
	return out
}

func render(result Result, requested []string) string {
	switch result.Code {
	case Good, NoChange:
		addresses := requested
		if len(result.Addresses) != 0 {
			addresses = make([]string, 0, len(result.Addresses))
			for _, addr := range result.Addresses {
				if !validAddress(addr) {
					return string(Temporary)
				}
				addresses = append(addresses, addr.String())
			}
		}
		if len(addresses) == 0 {
			return string(result.Code)
		}
		return string(result.Code) + " " + strings.Join(addresses, ",")
	case BadAuth, NoHost, NotFQDN, BadAgent, Abuse, Temporary:
		return string(result.Code)
	default:
		return string(Temporary)
	}
}
