package ddns

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func requestFor(query string) *http.Request {
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/nic/update", RawQuery: query}, Header: make(http.Header), RemoteAddr: "192.0.2.10:1234"}
	r.SetBasicAuth("record", "example-test-token")
	return r
}

func set(prefix string) Change {
	return Change{Action: Set, Prefix: netip.MustParsePrefix(prefix)}
}

func fromClient(prefix string) Change {
	change := set(prefix)
	change.FromClient = true
	return change
}

func TestRequestForms(t *testing.T) {
	const host = "hostname=a.example.test"
	v4, v6, client := set("192.0.2.1/32"), set("2001:db8::1/128"), fromClient("192.0.2.10/32")
	tests := []struct {
		name    string
		path    string
		query   string
		v4, v6  Change
		offline bool
		code    Code
	}{
		{name: "one address", query: host + "&myip=192.0.2.1", v4: v4},
		{name: "both families in myip", query: host + "&myip=192.0.2.1,2001:db8::1", v4: v4, v6: v6},
		{name: "wildcard option", query: host + "&myip=192.0.2.1&wildcard=ON", v4: v4},
		{name: "mail options", query: host + "&myip=192.0.2.1&mx=mail.example.test&backmx=NO", v4: v4},
		{name: "url option", query: host + "&myip=192.0.2.1&url=http://example.test/", v4: v4},
		{name: "system option", query: host + "&myip=192.0.2.1&system=anything", v4: v4},
		{name: "unknown and repeated option", query: host + "&myip=192.0.2.1&other=1&other=2", v4: v4},
		{name: "separate myipv6", query: host + "&myip=192.0.2.1&myipv6=2001:db8::1", v4: v4, v6: v6},
		{name: "myipv6 alone keeps IPv4", query: host + "&myipv6=2001:db8::1", v6: v6},
		{name: "same address twice", query: host + "&myip=2001:db8::1&myipv6=2001:db8::1", v6: v6},
		{name: "empty item", query: host + "&myip=192.0.2.1,", v4: v4},
		{name: "current OpenWrt path", path: "/v3/update", query: host + "&myip=192.0.2.1", v4: v4},
		{name: "private address", query: host + "&myip=192.168.1.5", v4: set("192.168.1.5/32")},
		{name: "IPv6 prefix", query: host + "&myipv6=2001:db8:12:3400::/56", v6: set("2001:db8:12:3400::/56")},
		{name: "prefix with host bits", query: host + "&myip=192.0.2.1,2001:db8:12:3400::5/64", v4: v4, v6: set("2001:db8:12:3400::5/64")},
		{name: "mapped address", query: host + "&myip=::ffff:192.0.2.1", v4: v4},
		{name: "no address", query: host, v4: client},
		{name: "empty myip", query: host + "&myip=", v4: client},
		{name: "empty myipv6 clears", query: host + "&myip=192.0.2.1&myipv6=", v4: v4, v6: Change{Action: Clear}},
		{name: "preserve IPv6", query: host + "&myip=192.0.2.1&myipv6=preserve", v4: v4},
		{name: "preserve IPv4", query: host + "&myip=preserve&myipv6=2001:db8::1", v6: v6},
		{name: "preserve only", query: host + "&myip=preserve"},
		{name: "offline", query: host + "&offline=YES", offline: true},
		{name: "not offline", query: host + "&offline=NOCHG", v4: client},

		{name: "ambiguous offline", query: host + "&offline=maybe", code: BadAgent},
		{name: "repeated address", query: host + "&myip=192.0.2.1&myip=192.0.2.1", code: BadAgent},
		{name: "two addresses of a family", query: host + "&myip=192.0.2.1,192.0.2.2", code: BadAgent},
		{name: "conflicting IPv6", query: host + "&myip=2001:db8::2&myipv6=2001:db8::1", code: BadAgent},
		{name: "IPv4 in myipv6", query: host + "&myipv6=192.0.2.1", code: BadAgent},
		{name: "invalid address", query: host + "&myip=invalid", code: BadAgent},
		{name: "invalid prefix", query: host + "&myipv6=2001:db8::/129", code: BadAgent},
		{name: "whole address space", query: host + "&myipv6=2001:db8::/0", code: BadAgent},
		{name: "mapped prefix", query: host + "&myipv6=::ffff:192.0.2.0/120", code: BadAgent},
		{name: "multicast", query: host + "&myip=224.0.0.1", code: BadAgent},
		{name: "scoped", query: host + "&myip=fe80::1%25eth0", code: BadAgent},
		{name: "bad encoding", query: "hostname=%zz", code: BadAgent},
		{name: "unknown path", path: "/update", query: host, code: BadAgent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := requestFor(tt.query)
			if tt.path != "" {
				r.URL.Path = tt.path
			}
			got, code := Parse(r, Options{})
			if code != tt.code || got.IPv4 != tt.v4 || got.IPv6 != tt.v6 || got.Offline != tt.offline {
				t.Fatalf("code %q, request %+v", code, got)
			}
			if code == "" && !reflect.DeepEqual(got.Hostnames, []string{"a.example.test."}) {
				t.Fatal(got.Hostnames)
			}
		})
	}
}

func TestHostnames(t *testing.T) {
	many := make([]string, 200)
	for i := range many {
		many[i] = strings.Repeat("a", i%60+1) + "." + strings.Repeat("b", i/60+1) + ".test"
	}
	for _, tt := range []struct {
		name  string
		value string
		want  int
		code  Code
	}{
		{name: "several with empty items", value: ",A.example.test.,,*.example.test, b.example.test,", want: 3},
		{name: "bounded only by size", value: strings.Join(many, ","), want: len(many)},
		{name: "missing", code: NotFQDN},
		{name: "only empty items", value: ",,", code: NotFQDN},
		{name: "single label", value: "localhost", code: NotFQDN},
		{name: "one invalid", value: "a.example.test,-b.example.test", code: NotFQDN},
		{name: "duplicate", value: "A.example.test,a.example.test.", code: BadAgent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, code := Parse(requestFor(url.Values{"hostname": {tt.value}}.Encode()), Options{MaxBytes: 1 << 20})
			if code != tt.code || len(got.Hostnames) != tt.want {
				t.Fatalf("code %q, %d names", code, len(got.Hostnames))
			}
		})
	}
}

func TestCredentials(t *testing.T) {
	const query = "hostname=a.example.test&username=user&password=parameter-token"
	header := func(values ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header["Authorization"] = values }
	}
	for _, tt := range []struct {
		name    string
		query   string
		edit    func(*http.Request)
		options Options
		want    Credential
	}{
		{name: "basic", query: query, want: Credential{Scheme: Basic, Username: "record", Secret: "example-test-token"}},
		{name: "bearer", query: query, edit: header("bearer header-token"), want: Credential{Scheme: Bearer, Secret: "header-token"}},
		{name: "parameters disabled", query: query, edit: header()},
		{name: "parameters", query: query, edit: header(), options: Options{ParameterCredentials: true}, want: Credential{Scheme: Parameters, Username: "user", Secret: "parameter-token"}},
		{name: "header takes precedence", query: query, options: Options{ParameterCredentials: true}, want: Credential{Scheme: Basic, Username: "record", Secret: "example-test-token"}},
		{name: "invalid header is not replaced", query: query, edit: header("Digest x"), options: Options{ParameterCredentials: true}},
		{name: "two headers", query: query, edit: header("Bearer a", "Bearer b")},
		{name: "missing password", query: "hostname=a.example.test&username=user", edit: header(), options: Options{ParameterCredentials: true}},
		{name: "repeated password", query: query + "&password=other", edit: header(), options: Options{ParameterCredentials: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := requestFor(tt.query)
			if tt.edit != nil {
				tt.edit(r)
			}
			got, code := Parse(r, tt.options)
			if got.Credential != tt.want || (code == BadAuth) != (tt.want == Credential{}) {
				t.Fatalf("code %q, scheme %q", code, got.Credential.Scheme)
			}
		})
	}
}

func TestClientComesFromEmbeddingProgram(t *testing.T) {
	r := requestFor("hostname=a.example.test")
	r.Header.Set("X-Forwarded-For", "198.51.100.4")
	got, code := Parse(r, Options{})
	if code != "" || got.IPv4 != fromClient("192.0.2.10/32") || got.Client.Encrypted {
		t.Fatalf("connection fallback: %+v %q", got, code)
	}
	if _, code = Parse(r, Options{RequireEncrypted: true}); code != BadAgent {
		t.Fatalf("plain connection: %q", code)
	}
	r.TLS = new(tls.ConnectionState)
	if got, code = Parse(r, Options{RequireEncrypted: true}); code != "" || !got.Client.Encrypted {
		t.Fatalf("encrypted connection: %q", code)
	}
	client := Client{Address: netip.MustParseAddr("2001:db8::7")}
	options := Options{Client: func(*http.Request) Client { return client }}
	if got, code = Parse(r, options); code != "" || got.IPv6 != fromClient("2001:db8::7/128") || got.IPv4.Action != Keep || got.Client.Encrypted {
		t.Fatalf("callback ignored: %+v %q", got, code)
	}
	r.URL.RawQuery += "&myipv6="
	if got, code = Parse(r, options); code != "" || got.IPv6 != (Change{Action: Clear}) {
		t.Fatalf("client address overrides an instruction: %+v %q", got, code)
	}
	r.URL.RawQuery = "hostname=a.example.test"
	options.RequireExplicitIP = true
	if _, code = Parse(r, options); code != BadAgent {
		t.Fatalf("explicit address policy: %q", code)
	}
	options.RequireExplicitIP = false
	client.Address = netip.Addr{}
	if _, code = Parse(r, options); code != Temporary {
		t.Fatalf("unknown client address: %q", code)
	}
}

func TestFormPostAndBounds(t *testing.T) {
	post := func(query, body string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/nic/update?"+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", "Bearer record-token")
		return r
	}
	const body = "hostname=a.example.test&myip=2001:db8::2"
	if got, code := Parse(post("", body), Options{MaxBytes: int64(len(body))}); code != "" || got.IPv6 != set("2001:db8::2/128") {
		t.Fatalf("POST result: %+v %q", got, code)
	}
	if _, code := Parse(post("", body), Options{MaxBytes: int64(len(body)) - 1}); code != BadAgent {
		t.Fatalf("oversized form: %q", code)
	}
	if _, code := Parse(post("hostname=a.example.test", "hostname=b.example.test"), Options{}); code != BadAgent {
		t.Fatalf("ambiguous query and form: %q", code)
	}
	if _, code := Parse(requestFor(body+"&"+strings.Repeat("x", 5000)), Options{}); code != BadAgent {
		t.Fatalf("oversized query: %q", code)
	}
	r := post("", body)
	r.Method = http.MethodPut
	if _, code := Parse(r, Options{}); code != BadAgent {
		t.Fatalf("method: %q", code)
	}
	apply := func(context.Context, Request) []Result { return nil }
	for _, options := range []Options{{MaxBytes: -1}, {Paths: []string{"update"}}, {Paths: []string{"/a?b"}}} {
		if _, err := NewHandler(options, apply); !errors.Is(err, ErrOptions) {
			t.Fatalf("options %+v: %v", options.Paths, err)
		}
	}
	if _, err := NewHandler(Options{}, nil); !errors.Is(err, ErrOptions) {
		t.Fatal(err)
	}
}

func TestHandlerAppliesRequestOnce(t *testing.T) {
	v4 := []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	for _, tt := range []struct {
		name    string
		query   string
		results []Result
		calls   int
		status  int
		body    string
	}{
		{name: "one line per name", query: "hostname=a.example.test,b.example.test,c.example.test&myip=192.0.2.1,2001:db8::1", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}, {Code: NoHost}, {Code: NoChange, Addresses: v4}}, body: "good 192.0.2.1,2001:db8::1\nnohost\nnochg 192.0.2.9\n"},
		{name: "prefix", query: "hostname=a.example.test&myipv6=2001:db8::/56", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}}, body: "good 2001:db8::/56\n"},
		{name: "offline", query: "hostname=a.example.test&offline=YES", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}}, body: "good\n"},
		{name: "refused credential", query: "hostname=a.example.test,b.example.test", calls: 1, status: http.StatusUnauthorized,
			results: []Result{{Code: BadAuth}, {Code: BadAuth}}, body: strings.Repeat("badauth\n", 2)},
		{name: "partly refused", query: "hostname=a.example.test,b.example.test", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}, {Code: BadAuth}}, body: "good 192.0.2.10\nbadauth\n"},
		{name: "missing result", query: "hostname=a.example.test,b.example.test", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}}, body: "911\n911\n"},
		{name: "invalid result", query: "hostname=a.example.test,b.example.test", calls: 1, status: http.StatusOK,
			results: []Result{{Code: "invalid\ntext"}, {Code: Good, Addresses: []netip.Addr{{}}}}, body: "911\n911\n"},
		{name: "rejected request", query: "hostname=a.example.test,b.example.test&myip=bad", status: http.StatusOK, body: "badagent\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			handler, err := NewHandler(Options{}, func(context.Context, Request) []Result { calls++; return tt.results })
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, requestFor(tt.query))
			if calls != tt.calls || w.Code != tt.status || w.Body.String() != tt.body || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("calls %d, status %d, body %q", calls, w.Code, w.Body.String())
			}
			if (w.Header().Get("WWW-Authenticate") != "") != (tt.status == http.StatusUnauthorized) {
				t.Fatal("authentication challenge")
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add("hostname=a.example.test&myip=192.0.2.1")
	f.Add("hostname=*.example.test,&myip=preserve&myipv6=2001:db8::/56&offline=YES")
	f.Fuzz(func(t *testing.T, query string) {
		request, code := Parse(requestFor(query), Options{})
		if code != "" {
			return
		}
		if len(request.Hostnames) == 0 || request.Credential.Secret == "" {
			t.Fatal("incomplete request")
		}
		for _, change := range [2]Change{request.IPv4, request.IPv6} {
			if (change.Action == Set) != change.Prefix.IsValid() {
				t.Fatal("inconsistent change")
			}
		}
		if request.IPv4.Action == Set && !request.IPv4.Prefix.Addr().Is4() || request.IPv6.Action == Set && !request.IPv6.Prefix.Addr().Is6() {
			t.Fatal("address of the wrong family")
		}
	})
}
