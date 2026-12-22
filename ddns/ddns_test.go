package ddns

import (
	"context"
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

func TestParse(t *testing.T) {
	tests := []struct {
		name  string
		query string
		code  Code
	}{
		{name: "single", query: "hostname=Host.Example.Test&myip=192.0.2.1"},
		{name: "dual", query: "hostname=host.example.test&myip=192.0.2.1,2001:db8::1"},
		{name: "wildcard", query: "hostname=*.example.test&myip=192.0.2.1"},
		{name: "implicit peer", query: "hostname=host.example.test"},
		{name: "multiple hosts", query: "hostname=a.example.test,b.example.test&myip=192.0.2.1"},
		{name: "legacy no change", query: "hostname=a.example.test&wildcard=NOCHG&mx=NOCHG&backmx=NOCHG&system=dyndns"},
		{name: "missing host", query: "myip=192.0.2.1", code: NotFQDN},
		{name: "short host", query: "hostname=localhost", code: NotFQDN},
		{name: "duplicate host", query: "hostname=A.example.test,a.example.test", code: BadAgent},
		{name: "duplicate key", query: "hostname=a.example.test&myip=192.0.2.1&myip=192.0.2.2", code: BadAgent},
		{name: "same family", query: "hostname=a.example.test&myip=192.0.2.1,192.0.2.2", code: BadAgent},
		{name: "invalid address", query: "hostname=a.example.test&myip=invalid", code: BadAgent},
		{name: "multicast", query: "hostname=a.example.test&myip=224.0.0.1", code: BadAgent},
		{name: "scope", query: "hostname=a.example.test&myip=fe80::1%25eth0", code: BadAgent},
		{name: "changed legacy field", query: "hostname=a.example.test&mx=mail.example.test", code: BadAgent},
		{name: "unknown field", query: "hostname=a.example.test&unknown=x", code: BadAgent},
		{name: "bad form encoding", query: "hostname=%zz", code: BadAgent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, code := Parse(requestFor(tt.query), Options{})
			if code != tt.code {
				t.Fatalf("got %q, want %q", code, tt.code)
			}
			if code == "" && (len(r.Addresses) == 0 || len(r.Hostnames) == 0 || r.Credential.Secret == "") {
				t.Fatal("incomplete successful parse")
			}
		})
	}
}

func TestCredentialAndPeerBoundaries(t *testing.T) {
	r := requestFor("hostname=a.example.test")
	r.Header.Set("X-Forwarded-For", "198.51.100.4")
	parsed, code := Parse(r, Options{})
	if code != "" || parsed.Addresses[0].String() != "192.0.2.10" {
		t.Fatalf("peer fallback: %v %s", parsed.Addresses, code)
	}
	if _, code = Parse(r, Options{RequireExplicitIP: true}); code != BadAgent {
		t.Fatalf("explicit address policy: %s", code)
	}
	if _, code = Parse(r, Options{RequireTLS: true}); code != BadAgent {
		t.Fatalf("TLS policy: %s", code)
	}
	r.Header.Set("Authorization", "Bearer test-record-token")
	parsed, code = Parse(r, Options{})
	if code != "" || parsed.Credential.Scheme != "Bearer" || parsed.Credential.Secret != "test-record-token" {
		t.Fatal("bearer parse")
	}
	r.Header.Del("Authorization")
	if _, code = Parse(r, Options{}); code != BadAuth {
		t.Fatalf("missing credential: %s", code)
	}
}

func TestFormPostAndBounds(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/nic/update", strings.NewReader("hostname=a.example.test&myip=2001:db8::2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("record", "example-test-token")
	parsed, code := Parse(r, Options{})
	if code != "" || parsed.Addresses[0].String() != "2001:db8::2" {
		t.Fatalf("POST result: %v %s", parsed.Addresses, code)
	}
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/nic/update?hostname=a.example.test", strings.NewReader("hostname=b.example.test"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("record", "example-test-token")
	if _, code = Parse(r, Options{}); code != BadAgent {
		t.Fatalf("ambiguous query/form: %s", code)
	}
	r = requestFor("hostname=a.example.test&myip=192.0.2.1&" + strings.Repeat("x", 5000))
	if _, code = Parse(r, Options{}); code == "" {
		t.Fatal("unbounded input")
	}
	if _, err := NewHandler(Options{MaxHosts: -1}, func(context.Context, Update) Result { return Result{Code: Good} }); !errors.Is(err, ErrOptions) {
		t.Fatalf("invalid options: %v", err)
	}
}

func TestHandlerAppliesOnlyValidatedRequest(t *testing.T) {
	var owners []string
	handler, err := NewHandler(Options{}, func(_ context.Context, update Update) Result {
		owners = append(owners, update.Hostname)
		if update.Hostname != "a.example.test." {
			return Result{Code: NoHost}
		}
		if update.Credential.Secret != "example-test-token" {
			return Result{Code: BadAuth}
		}
		return Result{Code: Good}
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, requestFor("hostname=a.example.test,b.example.test&myip=192.0.2.1"))
	if w.Code != http.StatusOK || w.Body.String() != "good 192.0.2.1\nnohost\n" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response: %d %q", w.Code, w.Body.String())
	}
	if !reflect.DeepEqual(owners, []string{"a.example.test.", "b.example.test."}) {
		t.Fatalf("application order: %v", owners)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, requestFor("hostname=a.example.test&myip=bad"))
	if len(owners) != 2 || w.Body.String() != "badagent\n" {
		t.Fatal("invalid request reached application")
	}
	r := requestFor("hostname=a.example.test")
	r.SetBasicAuth("record", "incorrect-test-token")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.Body.String() != "badauth\n" {
		t.Fatalf("unauthorized response: %d %q", w.Code, w.Body.String())
	}
}

func TestRenderResult(t *testing.T) {
	address := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	if got := render(Result{Code: NoChange}, address); got != "nochg 192.0.2.1" {
		t.Fatal(got)
	}
	if got := render(Result{Code: "invalid\ntext"}, address); got != "911" {
		t.Fatal(got)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("hostname=a.example.test&myip=192.0.2.1")
	f.Add("hostname=*.example.test&myip=2001:db8::2")
	f.Fuzz(func(t *testing.T, query string) {
		request, code := Parse(requestFor(query), Options{})
		if code == "" && (len(request.Hostnames) < 1 || len(request.Hostnames) > 20 || len(request.Addresses) < 1 || len(request.Addresses) > 2) {
			t.Fatal("successful parse violated bounds")
		}
	})
}

func TestConfiguredCapacity(t *testing.T) {
	if _, err := NewHandler(Options{MaxHosts: 21, MaxBytes: 2 << 20}, func(context.Context, Update) Result { return Result{Code: Good} }); err != nil {
		t.Fatal(err)
	}
}
