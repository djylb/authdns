// Package delegation collects direct-endpoint evidence before or after changing
// a delegation. It does not recurse, discover endpoints or validate a DNSSEC
// trust chain. A consistent report is configuration evidence, not a security or
// worldwide propagation guarantee.
package delegation

import (
	"context"
	"net/netip"
	"time"

	"github.com/djylb/authdns/internal/configerr"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Exchanger executes a nonrecursive request against exactly one supplied numeric
// endpoint. It must honor ctx and authenticate the response's transport source.
// The checker creates no network connections of its own.
type Exchanger interface {
	Exchange(ctx context.Context, network string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error)
}

// ExchangeFunc adapts a function to Exchanger.
type ExchangeFunc func(context.Context, string, netip.AddrPort, *dns.Msg) (*dns.Msg, error)

// Exchange calls the underlying transport function.
func (f ExchangeFunc) Exchange(ctx context.Context, network string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
	return f(ctx, network, endpoint, query)
}

// Endpoint names a server and one address to test. Multiple addresses for the
// same server are separate observations. Port 53 is conventional, not inferred.
type Endpoint struct {
	Name    string         `json:"name"`
	Address netip.AddrPort `json:"address"`
}

// Plan contains the desired zone and explicit candidate/parent endpoints.
// Parent is the actual enclosing parent zone, not a guessed public suffix.
// Nil DNSKEY or DS means no exact-set expectation; a non-nil empty slice expects
// absence. Even without expected DNSKEYs, parent DS records are compared to the
// DNSKEYs actually observed on every candidate endpoint.
type Plan struct {
	Origin      string
	Parent      string
	NameServers []string
	SOASerial   *uint32
	DNSKEY      []*dns.DNSKEY
	DS          []*dns.DS
	Authorities []Endpoint
	Parents     []Endpoint
}

// Options bounds one Check. Defaults are 2 seconds per query, 30 seconds total,
// 16 endpoints in total, and 1024 records per received message. Both transports
// are checked, with three requests per endpoint. Exchanger is required.
type Options struct {
	Exchanger    Exchanger
	Clock        timeshim.Clock
	QueryTimeout time.Duration
	TotalTimeout time.Duration
	MaxEndpoints int
	MaxRecords   int
}

// Role identifies the source of an observation.
type Role string

// Endpoint roles.
const (
	Authority Role = "authority"
	Parent    Role = "parent"
)

// State describes whether a reply supplies usable comparison evidence.
type State string

// Observation and DS-comparison states.
const (
	Unknown   State = "unknown"
	Observed  State = "observed"
	Mismatch  State = "mismatch"
	Truncated State = "truncated"
	Absent    State = "absent"
	Matched   State = "matched"
)

// Glue is one observed in-domain nameserver address from a parent referral.
type Glue struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
	TTL     uint32     `json:"ttl"`
}

// Observation preserves one direct query's outcome. The AD bit is deliberately
// not exposed as proof. Records are presentation-form copies of the requested
// RRset, not a complete zone and not a validated signed response.
type Observation struct {
	Role          Role          `json:"role"`
	Endpoint      Endpoint      `json:"endpoint"`
	Network       string        `json:"network"`
	Name          string        `json:"name"`
	State         State         `json:"state"`
	Reason        string        `json:"reason,omitempty"`
	Error         string        `json:"error,omitempty"`
	Rcode         int           `json:"rcode"`
	Elapsed       time.Duration `json:"elapsed"`
	Records       []string      `json:"records,omitempty"`
	Glue          []Glue        `json:"glue,omitempty"`
	records       []dns.RR
	Type          uint16 `json:"type"`
	Authoritative bool   `json:"authoritative"`
}

// Finding names a difference or missing piece of evidence. Observation is the
// corresponding index, or -1 when an endpoint was never configured.
type Finding struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Observation int    `json:"observation"`
}

// Report separates candidate readiness evidence from current-parent agreement.
// Consistent never asserts DNSSEC-chain validation or global cutover safety.
// ParentDS=Absent is an observed authoritative negative answer, not authenticated
// denial; no arbitrary direct server's AD bit changes that meaning.
type Report struct {
	Origin               string        `json:"origin"`
	CheckedAt            time.Time     `json:"checkedAt"`
	Complete             bool          `json:"complete"`
	CandidatesConsistent bool          `json:"candidatesConsistent"`
	ParentConsistent     bool          `json:"parentConsistent"`
	Consistent           bool          `json:"consistent"`
	ParentDS             State         `json:"parentDs"`
	Observations         []Observation `json:"observations"`
	Findings             []Finding     `json:"findings,omitempty"`
}

type checkError string

func (e checkError) Error() string { return string(e) }

// Is groups configuration failures under authdns.ErrConfig.
func (e checkError) Is(target error) bool { return e == ErrConfig && target == configerr.ErrInvalid }

// ErrConfig indicates invalid inputs or an absent transport implementation.
const ErrConfig checkError = "delegation: invalid configuration"

// Checker is immutable and safe for concurrent independent checks, provided its
// injected Exchanger is concurrency-safe. One check performs sequential queries.
type Checker struct {
	options Options
}
