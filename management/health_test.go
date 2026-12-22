package management

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/smart"
	"github.com/djylb/timeshim"
)

type shared struct{ frame smart.HealthFrame }

func (s *shared) Health(ctx context.Context) (smart.HealthFrame, error) {
	if err := ctx.Err(); err != nil {
		return smart.HealthFrame{}, err
	}
	return s.frame, nil
}
func (s *shared) PublishHealth(_ context.Context, f smart.HealthFrame) error {
	if f.Generation != s.frame.Generation+1 {
		return authdns.ErrRevision
	}
	s.frame = f
	return nil
}

func TestRemoteHealth(t *testing.T) {
	h := &HealthOptions{Store: new(shared), Policy: func(actor string, target, reporter uint64) (smart.Aggregation, bool) {
		return smart.Aggregation{Reporters: []smart.Reporter{{ID: 1, Generation: 1, Source: smart.Peer}}, MaxAge: 30000, MaxFuture: 1000, Merge: smart.DefaultMergePolicy(), Health: smart.DefaultHealthPolicy()}, actor == "writer" && reporter == 1 && target == 7
	}}
	handler, err := New(t.Context(), Options{Server: authdns.New(authdns.Config{}), Registry: new(memory), Health: h, Clock: timeshim.NewFake(time.UnixMilli(6000)), Authorize: func(*http.Request) string { return "writer" }})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()
	source := RemoteHealth{Transport: srv.Client().Transport, NewRequest: func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/health", nil)
	}}
	// Before the first image a reader starts without evidence.
	empty, err := source.Snapshot(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := empty.Health(7); ok {
		t.Fatal("evidence before the first image")
	}
	if _, err = source.Snapshot(t.Context(), 1); err == nil {
		t.Fatal("future generation")
	}
	report := Report{Target: 7, Observation: smart.Observation{ReporterID: 1, Generation: 1, Sequence: 1, At: 6000, Until: 26000, State: smart.Up}}
	send := func(status int) {
		t.Helper()
		raw, e := json.Marshal(report)
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/v1/health", strings.NewReader(string(raw)))
		req.Header.Set("If-Match", `"0"`)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	report.Target = 9
	send(403)
	report.Target = 7
	report.AlgorithmVersion = smart.AlgorithmVersion + 1
	send(409)
	report.AlgorithmVersion = smart.AlgorithmVersion
	send(204)
	send(412)
	raw, err := json.Marshal(h.Store.(*shared).frame.Image(nil))
	if err != nil {
		t.Fatal(err)
	}
	source.MaxBytes = int64(len(raw) + 1)
	v, err := source.Snapshot(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Health(7); !ok {
		t.Fatal("missing target")
	}
	if _, err = source.Snapshot(t.Context(), 2); err == nil {
		t.Fatal("wrong generation")
	}
}

func TestAlgorithmStatus(t *testing.T) {
	handler, err := New(t.Context(), Options{Server: authdns.New(authdns.Config{}), Registry: new(memory), Authorize: func(*http.Request) string { return "reader" }})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/status", nil))
	var status struct {
		AlgorithmVersion int `json:"algorithmVersion"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &status) != nil || status.AlgorithmVersion != smart.AlgorithmVersion {
		t.Error(w.Code, w.Body.String())
	}
}

func TestHealthReadBoundary(t *testing.T) {
	data := `{"Generation":1,"Targets":{}} `
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(data + r.URL.Query().Get("extra")))
	}))
	defer srv.Close()
	for _, tc := range []struct {
		size  int64
		extra string
		ok    bool
	}{{int64(len(data)) + 1, "", true}, {int64(len(data)), "", true}, {int64(len(data)), "+", false}, {math.MaxInt64, "%7B%7D", false}, {math.MaxInt64, "", true}} {
		source := RemoteHealth{MaxBytes: tc.size, NewRequest: func(ctx context.Context) (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"?extra="+tc.extra, nil)
		}}
		_, err := source.Snapshot(t.Context(), 1)
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
