// Package ddns parses the dyndns2 HTTP update protocol. Authentication,
// authorization, record ownership, rate limits and persistence belong to callers.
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

// Options bounds parsing. Its zero value accepts GET and form POST requests at
// /nic/update, at most 20 hostnames, and 4096 bytes of query or form data.
// The actual TCP peer supplies a missing myip; forwarded headers are never used.
type Options struct {
	Path              string
	MaxHosts          int
	MaxBytes          int64
	RequireTLS        bool
	RequireExplicitIP bool
}

// Credential is unverified authentication material. Treat Secret as sensitive.
// For Basic authentication, callers commonly use a record token as the password.
type Credential struct {
	Scheme   string
	Username string
	Secret   string
}

// Request is a validated protocol request; it conveys no permission to write.
type Request struct {
	Hostnames  []string
	Addresses  []netip.Addr
	Credential Credential
	Peer       netip.Addr
}

// Update is one host's update, passed to the application's authorization and
// persistence callback. An omitted address family means leave that family alone.
type Update struct {
	Hostname   string
	Addresses  []netip.Addr
	Credential Credential
	Peer       netip.Addr
}

// Result is the outcome after the application has authorized and committed the
// update. Addresses overrides the success response's address list when set.
type Result struct {
	Code      Code
	Addresses []netip.Addr
}

// ApplyFunc authorizes and updates one hostname. It must verify that the token
// permits exactly that owner and address family; parsing never grants authority.
type ApplyFunc func(context.Context, Update) Result

type optionError string

func (e optionError) Error() string { return string(e) }

// ErrOptions reports invalid parser bounds or an absent application callback.
const ErrOptions optionError = "ddns: invalid options"

// Handler implements the HTTP dyndns2 endpoint. It creates no listener or
// background goroutine. Configure TLS, request deadlines and an outer rate limit
// in the application's HTTP server.
type Handler struct {
	options Options
	apply   ApplyFunc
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
	return &Handler{options: options, apply: apply}, nil
}

func normalize(options Options) (Options, error) {
	if options.Path == "" {
		options.Path = "/nic/update"
	}
	if options.MaxHosts == 0 {
		options.MaxHosts = 20
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = 4096
	}
	if !strings.HasPrefix(options.Path, "/") || strings.ContainsAny(options.Path, "?#\r\n") || options.MaxHosts < 1 || options.MaxBytes < 1 {
		return Options{}, ErrOptions
	}
	return options, nil
}

// Parse validates request syntax and extracts credentials without checking them.
// The empty Code denotes success. Only the configured endpoint is accepted.
// Explicit malformed IP addresses fail; they never silently become the peer IP.
func Parse(r *http.Request, options Options) (Request, Code) {
	options, err := normalize(options)
	if err != nil || r == nil || r.URL == nil {
		return Request{}, BadAgent
	}
	if r.URL.Path != options.Path || r.URL.RawPath != "" || options.RequireTLS && r.TLS == nil {
		return Request{}, BadAgent
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return Request{}, BadAgent
	}
	if int64(len(r.URL.RawQuery)) > options.MaxBytes || len(r.Header.Values("Authorization")) != 1 {
		return Request{}, BadAuth
	}
	credential, ok := parseCredential(r, options.MaxBytes)
	if !ok {
		return Request{}, BadAuth
	}
	values, code := parameters(r, options.MaxBytes)
	if code != "" {
		return Request{}, code
	}
	hosts := strings.Split(values.Get("hostname"), ",")
	if len(hosts) > options.MaxHosts {
		return Request{}, NotFQDN
	}
	seen := make(map[string]struct{}, len(hosts))
	for i, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !validHostname(host) {
			return Request{}, NotFQDN
		}
		if _, exists := seen[host]; exists {
			return Request{}, BadAgent
		}
		seen[host] = struct{}{}
		hosts[i] = host + "."
	}
	peer := peerAddress(r.RemoteAddr)
	addresses, ok := parseAddresses(values.Get("myip"), peer, options.RequireExplicitIP)
	if !ok {
		return Request{}, BadAgent
	}
	return Request{Hostnames: hosts, Addresses: addresses, Credential: credential, Peer: peer}, ""
}

func parseCredential(r *http.Request, limit int64) (Credential, bool) {
	raw := r.Header.Get("Authorization")
	if int64(len(raw)) > limit {
		return Credential{}, false
	}
	if username, secret, ok := r.BasicAuth(); ok && secret != "" && !strings.ContainsAny(username+secret, "\x00\r\n") {
		return Credential{Scheme: "Basic", Username: username, Secret: secret}, true
	}
	parts := strings.Fields(raw)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && parts[1] != "" {
		return Credential{Scheme: "Bearer", Secret: parts[1]}, true
	}
	return Credential{}, false
}

func parameters(r *http.Request, limit int64) (url.Values, Code) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, BadAgent
	}
	if r.Method == http.MethodPost {
		media, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if parseErr != nil || media != "application/x-www-form-urlencoded" || r.Body == nil {
			return nil, BadAgent
		}
		body, readErr := io.ReadAll(io.LimitReader(r.Body, min(limit, math.MaxInt64-1)+1))
		if readErr != nil || int64(len(body))+int64(len(r.URL.RawQuery)) > limit {
			return nil, BadAgent
		}
		form, formErr := url.ParseQuery(string(body))
		if formErr != nil {
			return nil, BadAgent
		}
		for key, list := range form {
			values[key] = append(values[key], list...)
		}
	}
	for key, list := range values {
		if len(list) != 1 {
			return nil, BadAgent
		}
		switch key {
		case "hostname", "myip":
		case "wildcard", "mx", "backmx", "offline":
			if !strings.EqualFold(list[0], "NOCHG") && list[0] != "" {
				return nil, BadAgent
			}
		case "system":
			if list[0] != "dyndns" && list[0] != "statdns" && list[0] != "custom" {
				return nil, BadAgent
			}
		default:
			return nil, BadAgent
		}
	}
	return values, ""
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

func peerAddress(remote string) netip.Addr {
	if addr, err := netip.ParseAddrPort(remote); err == nil {
		return addr.Addr().Unmap()
	}
	return netip.Addr{}
}

func parseAddresses(raw string, peer netip.Addr, explicit bool) ([]netip.Addr, bool) {
	if raw == "" {
		if explicit || !validAddress(peer) {
			return nil, false
		}
		return []netip.Addr{peer}, true
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 2 {
		return nil, false
	}
	addresses := make([]netip.Addr, 0, len(parts))
	for _, part := range parts {
		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, false
		}
		addr = addr.Unmap()
		if !validAddress(addr) || len(addresses) != 0 && addresses[0].Is4() == addr.Is4() {
			return nil, false
		}
		addresses = append(addresses, addr)
	}
	return addresses, true
}

func validAddress(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.IsUnspecified() && !addr.IsMulticast()
}

// ServeHTTP parses one bounded request and invokes Apply once per hostname in
// request order. Partial outcomes use one result line per host, as in dyndns2.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	request, code := Parse(r, h.options)
	if code != "" {
		if code == BadAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="authdns"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
		_, err := io.WriteString(w, string(code)+"\n")
		if err != nil {
			return
		}
		return
	}
	lines := make([]string, 0, len(request.Hostnames))
	for _, host := range request.Hostnames {
		update := Update{Hostname: host, Addresses: append([]netip.Addr(nil), request.Addresses...), Credential: request.Credential, Peer: request.Peer}
		result := h.apply(r.Context(), update)
		line := render(result, request.Addresses)
		lines = append(lines, line)
	}
	if len(lines) == 1 && lines[0] == string(BadAuth) {
		w.Header().Set("WWW-Authenticate", `Basic realm="authdns"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	_, err := io.WriteString(w, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return
	}
}

func render(result Result, requested []netip.Addr) string {
	switch result.Code {
	case Good, NoChange:
		addresses := result.Addresses
		if len(addresses) == 0 {
			addresses = requested
		}
		if len(addresses) == 0 || len(addresses) > 2 {
			return string(Temporary)
		}
		parts := make([]string, 0, len(addresses))
		for _, addr := range addresses {
			if !validAddress(addr) {
				return string(Temporary)
			}
			parts = append(parts, addr.String())
		}
		return string(result.Code) + " " + strings.Join(parts, ",")
	case BadAuth, NoHost, NotFQDN, BadAgent, Abuse, Temporary:
		return string(result.Code)
	default:
		return string(Temporary)
	}
}
