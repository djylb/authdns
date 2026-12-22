package management

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/smart"
)

// HealthStore persists an aggregator's durable state, including replay
// watermarks. PublishHealth must CAS the preceding generation.
type HealthStore interface {
	Health(ctx context.Context) (smart.HealthFrame, error)
	PublishHealth(ctx context.Context, frame smart.HealthFrame) error
}

// HealthOptions enables GET /v1/health. Policy additionally enables PUT and
// must bind the authenticated principal to a particular target and reporter.
// The reporter generation and source come from server configuration.
type HealthOptions struct {
	Store  HealthStore
	Policy func(actor string, target, reporter uint64) (smart.Aggregation, bool)
	Now    func() time.Time
}

// Report submits a single authenticated measurement.
type Report struct {
	AlgorithmVersion int               `json:"algorithmVersion,omitempty"`
	Target           uint64            `json:"target"`
	Observation      smart.Observation `json:"observation"`
}

func (a *api) health(w http.ResponseWriter, r *http.Request, actor string) {
	h := a.Health
	if r.Method != http.MethodGet && (r.Method != http.MethodPut || h.Policy == nil) {
		failure(w, http.StatusMethodNotAllowed)
		return
	}
	frame, err := h.Store.Health(r.Context())
	if err != nil {
		failure(w, http.StatusInternalServerError)
		return
	}
	if !check(w, r, frame.Generation) {
		return
	}
	if r.Method == http.MethodGet {
		if frame.Generation == 0 {
			failure(w, http.StatusNotFound)
			return
		}
		respond(w, frame.Image(nil))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.MaxBytes)
	var report Report
	if decode(r, &report) != nil {
		failure(w, http.StatusBadRequest)
		return
	}
	policy, allowed := h.Policy(actor, report.Target, report.Observation.ReporterID)
	if !allowed {
		failure(w, http.StatusForbidden)
		return
	}
	for _, version := range []int{report.AlgorithmVersion, frame.AlgorithmVersion} {
		if version != 0 && version != smart.AlgorithmVersion {
			http.Error(w, fmt.Sprintf("smart algorithm version mismatch (local %d, remote %d)", smart.AlgorithmVersion, version), http.StatusConflict)
			return
		}
	}
	now := h.Now
	if now == nil {
		now = time.Now
	}
	next, err := frame.Advance(report.Target, now().UnixMilli(), policy, report.Observation)
	if err != nil {
		failure(w, http.StatusBadRequest)
		return
	}
	finish(w, frame.Generation, h.Store.PublishHealth(r.Context(), next))
}

// RemoteHealth implements smart.HealthSource. NewRequest must supply a fresh,
// authenticated GET request to a trusted endpoint and bind the given context.
// The transport is invoked once, without following redirects. Use a deadline.
type RemoteHealth struct {
	Transport  http.RoundTripper
	NewRequest func(context.Context) (*http.Request, error)
	MaxBytes   int64
}

// Snapshot fetches and validates an image outside the query path.
func (h RemoteHealth) Snapshot(ctx context.Context, generation uint64) (smart.RuntimeReader, error) {
	if h.NewRequest == nil || h.MaxBytes < 0 {
		return nil, authdns.ErrConfig
	}
	req, err := h.NewRequest(ctx)
	if err != nil {
		return nil, err
	}
	if req == nil || req.Method != http.MethodGet {
		return nil, authdns.ErrConfig
	}
	if h.Transport == nil {
		h.Transport = http.DefaultTransport
	}
	response, err := h.Transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, authdns.ErrUnavailable
	}
	if h.MaxBytes == 0 {
		h.MaxBytes = 32 << 20
	}
	limit := h.MaxBytes
	if limit < math.MaxInt64 {
		limit++
	}
	reader := &io.LimitedReader{R: response.Body, N: limit}
	var image smart.RuntimeImage
	decoder := json.NewDecoder(reader)
	if decoder.Decode(&image) != nil || decoder.Decode(new(any)) != io.EOF || limit-reader.N > h.MaxBytes {
		return nil, authdns.ErrPacket
	}
	var local smart.MemoryHealth
	if err = local.Publish(image); err != nil {
		return nil, err
	}
	return local.Snapshot(ctx, generation)
}
