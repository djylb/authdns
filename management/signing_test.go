package management

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestSigning(t *testing.T) {
	now := time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)
	clock := timeshim.NewFake(now)
	registry := &memory{data: map[string][]byte{}, versions: map[string]uint64{}}
	var published []uint64
	options := Options{Server: authdns.New(authdns.Config{}), Registry: registry, Clock: clock, Authorize: func(*http.Request) string { return "writer" }}
	handler, err := New(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	caller(t, handler, "/v1/signing/example.")(http.MethodGet, "", "", http.StatusNotFound)
	options.Signing = &SigningOptions{
		Timing:  dnssec.Timing{MaxTTL: 300, DSTTL: 200},
		Changed: func(_ context.Context, _ string, state dnssec.State) { published = append(published, state.Step) },
	}
	if handler, err = New(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	call := caller(t, handler, "/v1/signing/example.")
	etag, _ := call(http.MethodGet, "", "", http.StatusNotFound)
	var document Signing
	post := func(request SigningRequest, status int) {
		t.Helper()
		body, marshalErr := json.Marshal(request)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		next, answer := call(http.MethodPost, etag, string(body), status)
		if status != http.StatusOK {
			return
		}
		etag, document = next, Signing{}
		if err = json.Unmarshal([]byte(answer), &document); err != nil {
			t.Fatal(err, answer)
		}
	}
	key := func(origin string) SigningKey {
		t.Helper()
		generated, keyErr := dnssec.Generate(origin, dns.ED25519, 100)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		return SigningKey{DNSKEY: generated.DNSKEY.String(), Role: "combined"}
	}
	first, second := key("example."), key("example.")
	post(SigningRequest{}, http.StatusBadRequest)
	post(SigningRequest{Change: []SigningKey{first}, Disable: true}, http.StatusBadRequest)
	post(SigningRequest{Change: []SigningKey{key("other.")}}, http.StatusBadRequest)
	post(SigningRequest{Change: []SigningKey{{DNSKEY: "example. 60 IN A 192.0.2.1", Role: "combined"}}}, http.StatusBadRequest)
	post(SigningRequest{Change: []SigningKey{first}}, http.StatusOK)
	if document.Phase != "introduced" || len(document.Keys) != 1 || document.Keys[0].Active != "combined" {
		t.Fatalf("%+v", document)
	}
	post(SigningRequest{Change: []SigningKey{second}}, http.StatusConflict)
	observe := func(applied uint64, parent []SigningParent, want string) {
		t.Helper()
		post(SigningRequest{Observation: &SigningObservation{Applied: applied, Parent: parent}}, http.StatusOK)
		if document.Wait == nil || document.Wait.For != want {
			t.Fatalf("%+v %+v", document, document.Wait)
		}
	}
	observe(document.Step+1, nil, "adopt")
	observe(document.Step, nil, "caches")
	clock.Advance(300 * time.Second)
	observe(document.Step, nil, "servers")
	if document.Phase != "parent" || len(document.Parent) != 1 || len(document.Signals) != 2 {
		t.Fatalf("%+v", document)
	}
	observe(document.Step, []SigningParent{{Known: true, DS: document.Parent}, {}}, "parent")
	observe(document.Step, []SigningParent{{Known: true, DS: document.Parent}, {Known: true, DS: document.Parent}}, "nothing")

	post(SigningRequest{Drop: []SigningDrop{{DNSKEY: first.DNSKEY, Successor: &second}}, Observation: &SigningObservation{Applied: document.Step}}, http.StatusOK)
	if len(document.Keys) != 1 || document.Keys[0].DNSKEY != second.DNSKEY || document.Exposure == nil || document.Exposure.Parent != "first" || !document.Exposure.FailUntil.After(clock.Now()) {
		t.Fatalf("%+v %+v", document, document.Exposure)
	}
	present := &SigningObservation{Latest: 40, Parent: []SigningParent{{Known: true, DS: document.Parent}}}
	post(SigningRequest{Drop: []SigningDrop{{DNSKEY: second.DNSKEY}}, Observation: present}, http.StatusConflict)
	post(SigningRequest{Adopt: []SigningKey{second}}, http.StatusBadRequest)
	old := key("example.")
	old.Role = "standby"
	post(SigningRequest{Adopt: []SigningKey{second, old}, Observation: present}, http.StatusOK)
	if document.Step != 41 || document.Phase != "stable" || len(document.Keys) != 2 || !document.Keys[1].Leaving || len(document.Parent) != 1 {
		t.Fatalf("%+v", document)
	}
	call(http.MethodGet, "", "", http.StatusOK)
	state, _, err := SigningState(t.Context(), registry, "EXAMPLE.")
	if err != nil || state.Step != document.Step || published[len(published)-1] != state.Step {
		t.Fatal(state.Step, published, err)
	}
}
