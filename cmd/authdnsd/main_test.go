package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/sqlite"
	"github.com/miekg/dns"
)

func TestBootstrap(t *testing.T) {
	c := config{Origin: "example.", ZoneFile: "example.zone", View: "public", Database: filepath.Join(t.TempDir(), "zones.sqlite")}
	for range 2 {
		store, err := sqlite.Open(t.Context(), c.Database, c.View)
		if err != nil {
			t.Fatal(err)
		}
		s, err := authdns.Open(t.Context(), authdns.Config{}, authdns.DatabaseOptions{Store: store})
		if err != nil {
			t.Fatal(err)
		}
		if err = seed(t.Context(), s, c); err != nil {
			t.Fatal(err)
		}
		if s.Revision() != 1 || len(s.Answer(t.Context(), new(dns.Msg).SetQuestion("www.example.", dns.TypeA), authdns.Client{}).Answer) != 1 {
			t.Fatal("bootstrap")
		}
		if err = store.Close(); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/zones", nil)
	auth := authorize("test")
	if auth(req) != "" {
		t.Fatal("missing token accepted")
	}
	req.Header.Set("Authorization", "Bearer test")
	if auth(req) == "" {
		t.Fatal("valid token refused")
	}
	c.Admin = "0.0.0.0:8080"
	c.DNS = "127.0.0.1:0"
	if serve(t.Context(), c, "01234567890123456789012345678901") == nil {
		t.Fatal("public management listener")
	}
}
