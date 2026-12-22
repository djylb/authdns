package management

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/djylb/authdns"
)

// TrafficLimits is the document of /v1/limits. Its fields follow authdns.Limits
// and authdns.RRL. Zero or absent selects the default. Negative values disable
// slip or a reservation or remove a bound. Only a positive responses.responses
// enables response rate limiting.
type TrafficLimits struct {
	Queries   QueryLimits    `json:"queries"`
	Responses ResponseLimits `json:"responses"`
}

// QueryLimits is the JSON form of authdns.Limits.
type QueryLimits struct {
	QueriesPerSecond int `json:"queriesPerSecond"`
	PerPrefix        int `json:"perPrefix"`
	BytesPerSecond   int `json:"bytesPerSecond"`
	Prefixes         int `json:"prefixes"`
	Shared           int `json:"shared"`
	Slip             int `json:"slip"`

	Connections               int `json:"connections"`
	ConnectionsPerPrefix      int `json:"connectionsPerPrefix"`
	Services                  int `json:"services"`
	ServicesPerPrefix         int `json:"servicesPerPrefix"`
	ReservedServices          int `json:"reservedServices"`
	ReservedServicesPerPrefix int `json:"reservedServicesPerPrefix"`
}

// ResponseLimits is the JSON form of authdns.RRL.
type ResponseLimits struct {
	Responses int `json:"responses"`
	Entries   int `json:"entries"`
	Shared    int `json:"shared"`
	Slip      int `json:"slip"`
}

// limited is the JSON form of authdns.LimitStats.
type limited struct {
	Queries   uint64 `json:"queries"`
	Bytes     uint64 `json:"bytes"`
	Source    uint64 `json:"source"`
	Shared    uint64 `json:"shared"`
	Responses uint64 `json:"responses"`
	Truncated uint64 `json:"truncated"`

	Connections          uint64 `json:"connections"`
	ConnectionsPerPrefix uint64 `json:"connectionsPerPrefix"`
	Services             uint64 `json:"services"`
	ServicesPerPrefix    uint64 `json:"servicesPerPrefix"`
}

const limitsKey = "limits"

// restoreLimits remembers the limits the server was configured with and applies
// the stored ones, if any.
func (a *api) restoreLimits(ctx context.Context) error {
	a.configured = TrafficLimits{Queries: QueryLimits(a.Server.Limits()), Responses: ResponseLimits(a.Server.RRL())}
	stored, revision, err := a.loadLimits(ctx)
	if err == nil {
		a.installLimits(stored, revision)
	}
	return err
}

// loadLimits returns the stored limits, or the configured ones.
func (a *api) loadLimits(ctx context.Context) (TrafficLimits, uint64, error) {
	raw, revision, err := a.Registry.Load(ctx, limitsKey)
	if err != nil || raw == nil {
		return a.configured, revision, err
	}
	var stored TrafficLimits
	err = json.Unmarshal(raw, &stored)
	return stored, revision, err
}

// installLimits ignores a revision that concurrent requests have overtaken.
func (a *api) installLimits(limits TrafficLimits, revision uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if revision <= a.installed {
		return
	}
	a.installed = revision
	a.Server.SetLimits(authdns.Limits(limits.Queries))
	a.Server.SetRRL(authdns.RRL(limits.Responses))
}

func (a *api) limits(w http.ResponseWriter, r *http.Request) {
	current, revision, err := a.loadLimits(r.Context())
	if err != nil {
		failure(w, http.StatusInternalServerError)
		return
	}
	if !check(w, r, revision) {
		return
	}
	var raw []byte
	next := a.configured
	switch r.Method {
	case http.MethodGet:
		respond(w, current)
		return
	case http.MethodPut:
		next = TrafficLimits{}
		if decode(r, &next) != nil {
			failure(w, http.StatusBadRequest)
			return
		}
		if raw, err = json.Marshal(next); err != nil {
			failure(w, http.StatusInternalServerError)
			return
		}
	}
	if err = a.Registry.Save(r.Context(), limitsKey, revision, raw); err == nil {
		a.installLimits(next, revision+1)
	}
	finish(w, revision, err)
}
