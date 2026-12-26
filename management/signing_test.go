package management

import (
	"context"
	"encoding/json"
	"errors"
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
	post(SigningRequest{Adopt: &[]SigningKey{second}}, http.StatusBadRequest)
	old := key("example.")
	old.Role = "standby"
	post(SigningRequest{Adopt: &[]SigningKey{second, old}, Observation: present}, http.StatusOK)
	if document.Step != 41 || document.Phase != "stable" || len(document.Keys) != 2 || !document.Keys[1].Leaving || len(document.Parent) != 1 {
		t.Fatalf("%+v", document)
	}
	ahead := &SigningObservation{At: clock.Now().Add(time.Minute + time.Second), Applied: document.Step}
	post(SigningRequest{Observation: ahead}, http.StatusBadRequest)
	ahead.At = clock.Now().Add(time.Minute)
	post(SigningRequest{Observation: ahead}, http.StatusOK)
	call(http.MethodGet, "", "", http.StatusOK)
	state, _, err := SigningState(t.Context(), registry, "EXAMPLE.")
	if err != nil {
		t.Fatal(err)
	}
	if state.Step != document.Step || published[len(published)-1] != state.Step {
		t.Fatal(state.Step, published)
	}
}

func TestSigningTiming(t *testing.T) {
	for _, timing := range []dnssec.Timing{{KeySetValidity: -1}, {DSValidity: -1}} {
		_, err := New(t.Context(), Options{Server: authdns.New(authdns.Config{}), Registry: &memory{}, Authorize: func(*http.Request) string { return "writer" }, Signing: &SigningOptions{Timing: timing}})
		if !errors.Is(err, dnssec.ErrConfig) || !errors.Is(err, authdns.ErrConfig) {
			t.Fatal(err)
		}
	}
}

func TestSigningPublication(t *testing.T) {
	registry := &memory{data: map[string][]byte{}, versions: map[string]uint64{}}
	// A default validity from this date cannot be represented in the response.
	clock := timeshim.NewFake(time.Date(9999, time.December, 31, 12, 0, 0, 0, time.UTC))
	var published []uint64
	handler, err := New(t.Context(), Options{Server: authdns.New(authdns.Config{}), Registry: registry, Clock: clock, Authorize: func(*http.Request) string { return "writer" }, Signing: &SigningOptions{
		Timing:  dnssec.Timing{DSTTL: 200},
		Changed: func(_ context.Context, _ string, s dnssec.State) { published = append(published, s.Step) },
	}})
	if err != nil {
		t.Fatal(err)
	}
	call := caller(t, handler, "/v1/signing/example.")
	tag, _ := call(http.MethodGet, "", "", http.StatusNotFound)
	key := func(role dnssec.Role) (SigningKey, string) {
		t.Helper()
		k, keyErr := dnssec.GenerateRole("example.", dns.ED25519, 100, role)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		return SigningKey{DNSKEY: k.DNSKEY.String(), Role: role.String()}, k.DNSKEY.ToDS(dns.SHA256).String()
	}
	ksk, a := key(dnssec.KeySigning)
	spare, b := key(dnssec.KeySigning)
	zsk, z := key(dnssec.ZoneSigning)
	next, _ := key(dnssec.ZoneSigning)
	post := func(request SigningRequest, status int) Signing {
		t.Helper()
		raw, marshalErr := json.Marshal(request)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		etag, answer := call(http.MethodPost, tag, string(raw), status)
		var document Signing
		if status == http.StatusOK {
			tag = etag
			if err = json.Unmarshal([]byte(answer), &document); err != nil {
				t.Fatal(err)
			}
		}
		return document
	}
	o := &SigningObservation{Parent: []SigningParent{{Known: true, DS: []string{a, z}}}}
	adopt := SigningRequest{Adopt: &[]SigningKey{ksk, spare, zsk}, Observation: o}
	first := post(adopt, http.StatusOK)
	if len(first.Parent) != 1 || len(first.Signals) != 2 || len(published) != 1 {
		t.Fatal(first, published)
	}
	call(http.MethodGet, "", "", http.StatusOK)
	o.Applied = first.Step
	o.Parent[0].DS = []string{a, b}
	observed := post(SigningRequest{Observation: o}, http.StatusOK)
	if observed.Step != first.Step || len(observed.Signals) != 2 || len(published) != 1 {
		t.Fatal(observed, published)
	}
	second := post(adopt, http.StatusOK)
	if second.Step <= first.Step || len(second.Signals) != 4 || len(published) != 2 {
		t.Fatal(second, published)
	}
	before := tag
	post(SigningRequest{Drop: []SigningDrop{{DNSKEY: zsk.DNSKEY, Successor: &next}}}, http.StatusInternalServerError)
	after, _ := call(http.MethodGet, "", "", http.StatusOK)
	if before != after || len(published) != 2 {
		t.Fatal("unencodable response committed", before, after, published)
	}
}

// A stored state of another format is neither shown nor continued. An
// adoption replaces it, also for a zone that is no longer signed.
func TestSigningOtherFormat(t *testing.T) {
	id := signing + "/example."
	registry := &memory{data: map[string][]byte{id: []byte(`{"step":7,"keys":[]}`)}, versions: map[string]uint64{id: 1}}
	handler, err := New(t.Context(), Options{Server: authdns.New(authdns.Config{}), Registry: registry, Authorize: func(*http.Request) string { return "writer" }, Signing: &SigningOptions{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = SigningState(t.Context(), registry, "example."); !errors.Is(err, dnssec.ErrFormat) {
		t.Fatal(err)
	}
	call := caller(t, handler, "/v1/signing/example.")
	tag, _ := call(http.MethodGet, "", "", http.StatusConflict)
	o := &SigningObservation{Latest: 9, Parent: []SigningParent{{Known: true}}, At: time.Date(2026, time.December, 22, 0, 0, 0, 0, time.UTC)}
	post := func(request SigningRequest, status int) string {
		t.Helper()
		raw, marshalErr := json.Marshal(request)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		_, answer := call(http.MethodPost, tag, string(raw), status)
		return answer
	}
	post(SigningRequest{Observation: o}, http.StatusConflict)
	var document Signing
	if err = json.Unmarshal([]byte(post(SigningRequest{Adopt: &[]SigningKey{}, Observation: o}, http.StatusOK)), &document); err != nil {
		t.Fatal(err)
	}
	if document.Step != 10 || document.Behind != 9 || len(document.Keys) != 0 {
		t.Fatalf("%+v", document)
	}
	state, _, err := SigningState(t.Context(), registry, "example.")
	if err != nil || state.Step != 10 || !state.ObservedAt.Equal(o.At) {
		t.Fatal(state, err)
	}
}
