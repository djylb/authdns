package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/djylb/authdns"
)

// caller sends authorized requests and returns the answer.
func caller(t *testing.T, handler http.Handler, path string) func(method, etag, body string, status int) (string, string) {
	t.Helper()
	return func(method, etag, body string, status int) (string, string) {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		if etag != "" {
			request.Header.Set("If-Match", etag)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Header().Get("ETag"), w.Body.String()
	}
}

func TestLimits(t *testing.T) {
	registry := &memory{data: map[string][]byte{}, versions: map[string]uint64{}}
	configured := authdns.Config{Limits: authdns.Limits{PerPrefix: 7}, RRL: authdns.RRL{Responses: 5}}
	open := func() (*authdns.Server, func(method, etag, body string, status int) (string, string)) {
		server := authdns.New(configured)
		handler, err := New(t.Context(), Options{Server: server, Registry: registry, Authorize: func(*http.Request) string { return "writer" }})
		if err != nil {
			t.Fatal(err)
		}
		return server, caller(t, handler, "/v1/limits")
	}
	server, call := open()
	first, body := call(http.MethodGet, "", "", http.StatusOK)
	var document TrafficLimits
	if err := json.Unmarshal([]byte(body), &document); err != nil || document.Queries.PerPrefix != 7 || document.Responses.Responses != 5 {
		t.Fatal(err, body)
	}
	call(http.MethodPut, "", `{}`, http.StatusPreconditionRequired)
	call(http.MethodPut, first, `{"queries":{"perSource":1}}`, http.StatusBadRequest)
	call(http.MethodPost, first, `{}`, http.StatusMethodNotAllowed)
	second, _ := call(http.MethodPut, first, `{"queries":{"perPrefix":-1,"slip":3,"reservedServices":2,"reservedServicesPerPrefix":-1}}`, http.StatusNoContent)
	call(http.MethodPut, first, `{}`, http.StatusPreconditionFailed)
	want := authdns.Limits{PerPrefix: -1, Slip: 3, ReservedServices: 2, ReservedServicesPerPrefix: -1}
	if server.Limits() != want || server.RRL() != (authdns.RRL{}) {
		t.Fatal("stored limits not applied", server.Limits(), server.RRL())
	}
	// The stored limits outlive the process.
	if server, call = open(); server.Limits() != want {
		t.Fatal("stored limits not restored", server.Limits())
	}
	call(http.MethodDelete, second, "", http.StatusNoContent)
	if server.Limits() != configured.Limits || server.RRL() != configured.RRL {
		t.Fatal("configured limits not restored", server.Limits(), server.RRL())
	}
}

func TestOvertakenLimitsAreIgnored(t *testing.T) {
	a := &api{Server: authdns.New(authdns.Config{})}
	a.installLimits(TrafficLimits{Queries: QueryLimits{PerPrefix: 2}}, 2)
	a.installLimits(TrafficLimits{Queries: QueryLimits{PerPrefix: 1}}, 1)
	if got := a.Server.Limits().PerPrefix; got != 2 {
		t.Fatal("older revision installed", got)
	}
}
