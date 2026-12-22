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
	// RequireExplicitIP never falls back to the address of the sender.
	RequireExplicitIP bool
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

// Action tells what a request asks for one address family.
type Action uint8

const (
	// Keep leaves the family as it is. It applies to families that the request
	// does not mention and to the value "preserve".
	Keep Action = iota
	// Set replaces the family with Change.Prefix.
	Set
	// Clear removes the family. An empty myipv6 parameter asks for this.
	Clear
)

// Change is the requested change of one address family.
type Change struct {
	// Prefix is the address as sent, with a full-length prefix unless the
	// request named a network. A shorter prefix leaves the remaining host bits
	// to the application, which may combine it with a stored suffix. Host bits
	// that the client sent along are preserved.
	Prefix netip.Prefix
	Action Action
	// FromClient marks an address taken from Request.Client, because the request
	// contained none.
	FromClient bool
}

// Request is a validated protocol request; it conveys no permission to write.
type Request struct {
	// Hostnames are distinct lowercase names with a trailing dot, in request order.
	Hostnames  []string
	Credential Credential
	Client     Client
	IPv4, IPv6 Change
	// Offline asks to take the names offline. An address is then optional, and
	// the sender's address is not filled in.
	Offline bool
}

// Result is the outcome for one host name after the application has authorized
// and committed the update. Addresses replaces the requested addresses in the
// response when set.
type Result struct {
	Code      Code
	Addresses []netip.Addr
}

// ApplyFunc authorizes and applies one request as a whole, so that all its host
// names can be committed together. It returns one result per host name, in the
// same order. It must verify that the credential permits exactly those names
// and families; parsing never grants authority.
type ApplyFunc func(context.Context, Request) []Result

type optionError string

func (e optionError) Error() string { return string(e) }

// ErrOptions reports invalid parser bounds or an absent application callback.
const ErrOptions optionError = "ddns: invalid options"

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
		return nil, fmt.Errorf("%w: missing update callback", ErrOptions)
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
		return Options{}, ErrOptions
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
// The empty Code denotes success. A malformed host name or address rejects the
// whole request; it never silently becomes the address of the sender. When that
// address is needed but unknown, the code is Temporary. Obsolete and unknown
// parameters are ignored.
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
	var code Code
	if request.Hostnames, code = parseHostnames(values); code != "" {
		return Request{}, code
	}
	if request.Offline, ok = parseOffline(values); !ok {
		return Request{}, BadAgent
	}
	if code = request.parseAddresses(values, options.RequireExplicitIP); code != "" {
		return Request{}, code
	}
	return request, ""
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
	username, _, ok := single(values, "username")
	if !ok {
		return Credential{}, false
	}
	secret, _, ok := single(values, "password")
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

// single returns the only value of a parameter. Repeating one that takes part
// in the update is ambiguous.
func single(values url.Values, key string) (value string, present, ok bool) {
	list := values[key]
	switch len(list) {
	case 0:
		return "", false, true
	case 1:
		return list[0], true, true
	default:
		return "", true, false
	}
}

// items splits a comma-separated value and skips empty items, which clients
// leave behind when a template variable has no value.
func items(value string) []string {
	var out []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseHostnames(values url.Values) ([]string, Code) {
	value, _, ok := single(values, "hostname")
	if !ok {
		return nil, BadAgent
	}
	hosts := items(value)
	if len(hosts) == 0 {
		return nil, NotFQDN
	}
	seen := make(map[string]struct{}, len(hosts))
	for i, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !validHostname(host) {
			return nil, NotFQDN
		}
		if _, exists := seen[host]; exists {
			return nil, BadAgent
		}
		seen[host] = struct{}{}
		hosts[i] = host + "."
	}
	return hosts, ""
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
	value, _, ok := single(values, "offline")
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

// parseAddresses reads myip, which may hold both families, and myipv6. The
// address of the client is used only if the request has none, and only for a
// family without an instruction of its own.
func (r *Request) parseAddresses(values url.Values, explicit bool) Code {
	mixed, _, ok := single(values, "myip")
	if !ok {
		return BadAgent
	}
	v6, present, ok := single(values, "myipv6")
	if !ok {
		return BadAgent
	}
	var instructed4, instructed6 bool
	if strings.EqualFold(strings.TrimSpace(mixed), "preserve") {
		mixed, instructed4 = "", true
	}
	if strings.EqualFold(strings.TrimSpace(v6), "preserve") {
		v6, instructed6 = "", true
	} else if present && len(items(v6)) == 0 {
		r.IPv6.Action, instructed6 = Clear, true
	}
	for _, item := range items(mixed) {
		prefix, valid := parsePrefix(item)
		if !valid || !r.set(prefix) {
			return BadAgent
		}
	}
	for _, item := range items(v6) {
		prefix, valid := parsePrefix(item)
		if !valid || prefix.Addr().Is4() || !r.set(prefix) {
			return BadAgent
		}
	}
	if r.Offline || r.IPv4.Action == Set || r.IPv6.Action == Set {
		return ""
	}
	address := r.Client.Address
	switch {
	case explicit:
		if instructed4 || instructed6 {
			return ""
		}
		return BadAgent
	case !validAddress(address):
		if instructed4 || instructed6 {
			return ""
		}
		return Temporary
	case address.Is4() && !instructed4:
		r.IPv4 = Change{Action: Set, Prefix: hostPrefix(address), FromClient: true}
	case address.Is6() && !instructed6:
		r.IPv6 = Change{Action: Set, Prefix: hostPrefix(address), FromClient: true}
	}
	return ""
}

// set records an address and rejects a second, different one of its family.
func (r *Request) set(prefix netip.Prefix) bool {
	change := &r.IPv6
	if prefix.Addr().Is4() {
		change = &r.IPv4
	}
	if change.Action == Set {
		return change.Prefix == prefix
	}
	if change.Action == Clear {
		return false
	}
	change.Action, change.Prefix = Set, prefix
	return true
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

// ServeHTTP parses one bounded request, invokes the callback once and writes one
// result line per host name. A request rejected by Parse gets a single line.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	var lines []string
	if request, code := Parse(r, h.options); code != "" {
		lines = []string{string(code)}
	} else {
		lines = h.lines(r.Context(), request)
	}
	if !slices.ContainsFunc(lines, func(line string) bool { return line != string(BadAuth) }) {
		w.Header().Set("WWW-Authenticate", `Basic realm="authdns"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return
	}
}

func (h *Handler) lines(ctx context.Context, request Request) []string {
	lines := make([]string, len(request.Hostnames))
	requested := request.addresses()
	results := h.apply(ctx, request)
	for i := range lines {
		lines[i] = string(Temporary)
		if len(results) == len(lines) {
			lines[i] = render(results[i], requested)
		}
	}
	return lines
}

// addresses returns the requested addresses in response form.
func (r *Request) addresses() []string {
	var out []string
	for _, change := range [2]Change{r.IPv4, r.IPv6} {
		if change.Action != Set {
			continue
		}
		if change.Prefix.IsSingleIP() {
			out = append(out, change.Prefix.Addr().String())
		} else {
			out = append(out, change.Prefix.String())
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
