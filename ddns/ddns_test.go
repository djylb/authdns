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

func set(prefixes ...string) Change {
	change := Change{State: Set}
	for _, prefix := range prefixes {
		change.Prefixes = append(change.Prefixes, netip.MustParsePrefix(prefix))
	}
	return change
}

func (c Change) with(shared, perName bool) Change {
	c.Shared, c.PerName = shared, perName
	return c
}

func shared(prefixes ...string) Change { return set(prefixes...).with(true, false) }

func TestRequestForms(t *testing.T) {
	const host = "hostname=a.example.test"
	v4, v6 := shared("192.0.2.1/32"), set("2001:db8::1/128")
	empty, preserve, blank := Change{State: Empty}, Change{State: Preserve}, Change{State: Blank, Shared: true}
	tests := []struct {
		name    string
		path    string
		query   string
		v4, v6  Change
		sender  string
		offline bool
		reject  Code
		code    Code
	}{
		{name: "one address", query: host + "&myip=192.0.2.1", v4: v4},
		{name: "both families in myip", query: host + "&myip=192.0.2.1,2001:db8::1", v4: v4, v6: shared("2001:db8::1/128")},
		{name: "wildcard option", query: host + "&myip=192.0.2.1&wildcard=ON", v4: v4},
		{name: "mail options", query: host + "&myip=192.0.2.1&mx=mail.example.test&backmx=NO", v4: v4},
		{name: "url option", query: host + "&myip=192.0.2.1&url=http://example.test/", v4: v4},
		{name: "system option", query: host + "&myip=192.0.2.1&system=anything", v4: v4},
		{name: "unknown and repeated option", query: host + "&myip=192.0.2.1&other=1&other=2", v4: v4},
		{name: "separate myipv6", query: host + "&myip=192.0.2.1&myipv6=2001:db8::1", v4: v4, v6: v6},
		{name: "myipv6 alone", query: host + "&myipv6=2001:db8::1", v6: v6},
		{name: "myipv4 and ipv6", query: host + "&myipv4=192.0.2.1&ipv6=2001:db8::1", v4: set("192.0.2.1/32"), v6: v6},
		{name: "ip", query: host + "&ip=2001:db8::1,192.0.2.1", v4: v4, v6: shared("2001:db8::1/128")},
		{name: "IPv4 order", query: host + "&ip=192.0.2.3&myipv4=192.0.2.2&myip=192.0.2.1", v4: v4},
		{name: "IPv6 order", query: host + "&ip=2001:db8::4&myip=2001:db8::3&ipv6=2001:db8::2&myipv6=2001:db8::1", v6: v6},
		{name: "other family in an earlier parameter", query: host + "&myip=2001:db8::1&myipv4=192.0.2.1", v4: set("192.0.2.1/32"), v6: shared("2001:db8::1/128")},
		{name: "several addresses", query: host + "&myip=192.0.2.1,2001:db8::1,192.0.2.2,192.0.2.1&myipv6=2001:db8::1,2001:db8::2", v4: shared("192.0.2.1/32", "192.0.2.2/32"), v6: set("2001:db8::1/128", "2001:db8::2/128")},
		{name: "empty item", query: host + "&myip=192.0.2.1,", v4: v4, v6: blank},
		{name: "only empty items", query: host + "&myip=,", v4: blank, v6: blank, sender: "192.0.2.10"},
		{name: "v3 path", path: "/v3/update", query: host + "&myip=192.0.2.1", v4: v4},
		{name: "private address", query: host + "&myip=192.168.1.5", v4: shared("192.168.1.5/32")},
		{name: "IPv6 network", query: host + "&ipv6=2001:db8:1:2::/64", v6: set("2001:db8:1:2::/64")},
		{name: "networks of both families", query: host + "&myip=192.0.2.0/24,2001:db8:12:3400::5/56", v4: shared("192.0.2.0/24"), v6: shared("2001:db8:12:3400::5/56")},
		{name: "mapped address", query: host + "&myip=::ffff:192.0.2.1", v4: v4},
		{name: "no address", query: host, sender: "192.0.2.10"},
		{name: "empty myip", query: host + "&myip=", v4: empty.with(true, false), v6: empty.with(true, false), sender: "192.0.2.10"},
		{name: "empty myipv4", query: host + "&myipv4=", v4: empty},
		{name: "empty myipv6", query: host + "&myip=192.0.2.1&myipv6=", v4: v4, v6: empty},
		{name: "empty myipv6 without address", query: host + "&myipv6=", v6: empty, sender: "192.0.2.10"},
		{name: "preserve IPv6", query: host + "&myip=192.0.2.1&myipv6=preserve", v4: v4, v6: preserve},
		{name: "preserve both", query: host + "&myip=preserve", v4: preserve.with(true, false), v6: preserve.with(true, false)},
		{name: "preserve in a list", query: host + "&myipv6=preserve,", v6: preserve, sender: "192.0.2.10"},
		{name: "override", query: host + "&myip=192.0.2.9&myipv4:a.example.test=192.0.2.1", v4: set("192.0.2.1/32").with(false, true)},
		{name: "override one family", query: host + "&myip=192.0.2.1,2001:db8::1&myipv6:A.example.test.=", v4: v4, v6: empty.with(false, true)},
		{name: "override without hostname", query: "myipv4:a.example.test=192.0.2.1,192.0.2.2", v4: set("192.0.2.1/32", "192.0.2.2/32").with(false, true)},
		{name: "override replaces a malformed value", query: host + "&myip=bad&myipv4:a.example.test=preserve&myipv6:a.example.test=preserve", v4: preserve.with(false, true), v6: preserve.with(false, true)},
		{name: "offline", query: host + "&offline=YES", offline: true},
		{name: "not offline", query: host + "&offline=NOCHG", sender: "192.0.2.10"},

		{name: "repeated address parameter", query: host + "&myip=192.0.2.1&myip=192.0.2.1", reject: BadAgent},
		{name: "address and preserve", query: host + "&myipv4=192.0.2.1,preserve", reject: BadAgent},
		{name: "network and address", query: host + "&myipv6=2001:db8::/64,2001:db8::1", reject: BadAgent},
		{name: "IPv4 in myipv6", query: host + "&myipv6=192.0.2.1", reject: BadAgent},
		{name: "invalid address", query: host + "&myip=invalid", reject: BadAgent},
		{name: "invalid network", query: host + "&myipv6=2001:db8::/129", reject: BadAgent},
		{name: "whole address space", query: host + "&myipv6=2001:db8::/0", reject: BadAgent},
		{name: "mapped network", query: host + "&myipv6=::ffff:192.0.2.0/120", reject: BadAgent},
		{name: "multicast", query: host + "&myip=224.0.0.1", reject: BadAgent},
		{name: "scoped", query: host + "&myip=fe80::1%25eth0", reject: BadAgent},
		{name: "ambiguous override", query: host + "&myipv4:a.example.test=192.0.2.1&myipv4:a.example.test.=192.0.2.2", reject: BadAgent},

		{name: "ambiguous offline", query: host + "&offline=maybe", code: BadAgent},
		{name: "repeated hostname", query: host + "&" + host, code: BadAgent},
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
			if code != tt.code || got.Offline != tt.offline {
				t.Fatalf("code %q, request %+v", code, got)
			}
			if code != "" {
				return
			}
			if tt.reject != "" {
				if len(got.Hosts) != 0 || !reflect.DeepEqual(got.Rejected, []Rejection{{Name: "a.example.test", Code: tt.reject}}) {
					t.Fatalf("request %+v", got)
				}
				return
			}
			if want := []Host{{Name: "a.example.test.", IPv4: tt.v4, IPv6: tt.v6}}; !reflect.DeepEqual(got.Hosts, want) || len(got.Rejected) != 0 {
				t.Fatalf("got %+v, want %+v", got, want)
			}
			sender := ""
			if address, ok := got.SenderAddress(got.Hosts[0]); ok {
				sender = address.String()
			}
			if sender != tt.sender {
				t.Fatalf("sender address %q, want %q", sender, tt.sender)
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
		name     string
		value    string
		hosts    int
		rejected int
		code     Code
	}{
		{name: "several with empty items", value: ",A.example.test.,,*.example.test, b.example.test,", hosts: 3},
		{name: "bounded only by size", value: strings.Join(many, ","), hosts: len(many)},
		{name: "one invalid", value: "a.example.test,-b.example.test,localhost", hosts: 1, rejected: 2},
		{name: "duplicate", value: "A.example.test,a.example.test.", hosts: 1},
		{name: "missing", code: NotFQDN},
		{name: "only empty items", value: ",,", code: NotFQDN},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, code := Parse(requestFor(url.Values{"hostname": {tt.value}}.Encode()), Options{MaxBytes: 1 << 20})
			if code != tt.code || len(got.Hosts) != tt.hosts || len(got.Rejected) != tt.rejected {
				t.Fatalf("code %q, request %+v", code, got)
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
	parse := func(options Options) Request {
		t.Helper()
		got, code := Parse(r, options)
		if code != "" || len(got.Hosts) != 1 {
			t.Fatalf("code %q, request %+v", code, got)
		}
		return got
	}
	if got := parse(Options{}); got.Client != (Client{Address: netip.MustParseAddr("192.0.2.10")}) {
		t.Fatalf("connection fallback: %+v", got.Client)
	}
	if _, code := Parse(r, Options{RequireEncrypted: true}); code != BadAgent {
		t.Fatalf("plain connection: %q", code)
	}
	r.TLS = new(tls.ConnectionState)
	if got := parse(Options{RequireEncrypted: true}); !got.Client.Encrypted {
		t.Fatal("encrypted connection not reported")
	}
	client := Client{Address: netip.MustParseAddr("2001:db8::7")}
	options := Options{Client: func(*http.Request) Client { return client }}
	got := parse(options)
	if address, ok := got.SenderAddress(got.Hosts[0]); !ok || address != client.Address || got.Client.Encrypted {
		t.Fatalf("callback ignored: %+v", got.Client)
	}
	r.URL.RawQuery = "hostname=a.example.test&myipv6="
	got = parse(options)
	if _, ok := got.SenderAddress(got.Hosts[0]); ok {
		t.Fatal("sender address overrides an instruction")
	}
	r.URL.RawQuery = "hostname=a.example.test"
	client.Address = netip.Addr{}
	got = parse(options)
	if address, ok := got.SenderAddress(got.Hosts[0]); !ok || address.IsValid() {
		t.Fatalf("unknown sender: %v %v", address, ok)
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
	if got, code := Parse(post("", body), Options{MaxBytes: int64(len(body))}); code != "" || len(got.Hosts) != 1 || !reflect.DeepEqual(got.Hosts[0].IPv6, shared("2001:db8::2/128")) {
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
		{name: "lines follow the names sent", query: "hostname=b.example.test,bad_name.example.test,a.example.test,B.example.test.&myip=192.0.2.1&myipv4:a.example.test=bad&myipv6:c.example.test=2001:db8::3", calls: 1, status: http.StatusOK,
			results: []Result{{Code: Good}, {Code: NoChange}}, body: "good 192.0.2.1\nnotfqdn\nbadagent\ngood 192.0.2.1\nnochg 192.0.2.1,2001:db8::3\n"},
		{name: "refused next to a malformed name", query: "hostname=a.example.test,b", calls: 1, status: http.StatusUnauthorized, results: []Result{{Code: BadAuth}}, body: "badauth\nnotfqdn\n"},
		{name: "malformed for every name", query: "hostname=a.example.test,b.example.test&myipv4=bad", status: http.StatusOK, body: strings.Repeat("badagent\n", 2)},
		{name: "malformed as a whole", query: "hostname=a.example.test,b.example.test&offline=maybe", status: http.StatusOK, body: "badagent\n"},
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
	f.Add("hostname=*.example.test,&myip=preserve&ipv6=2001:db8::/56&offline=YES")
	f.Add("hostname=a.example.test,b&myipv4:a.example.test,c.example.test=192.0.2.1,&ip=")
	f.Fuzz(func(t *testing.T, query string) {
		request, code := Parse(requestFor(query), Options{})
		if code != "" {
			return
		}
		if len(request.Hosts)+len(request.Rejected) == 0 || request.Credential.Secret == "" {
			t.Fatal("incomplete request")
		}
		for _, host := range request.Hosts {
			for ipv4, change := range map[bool]Change{true: host.IPv4, false: host.IPv6} {
				if (change.State == Set) != (len(change.Prefixes) != 0) {
					t.Fatal("inconsistent change")
				}
				for _, prefix := range change.Prefixes {
					if !prefix.IsValid() || prefix.Addr().Is4() != ipv4 || !prefix.IsSingleIP() && len(change.Prefixes) != 1 {
						t.Fatal("invalid address")
					}
				}
			}
		}
	})
}
