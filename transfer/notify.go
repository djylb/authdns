package transfer

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Target is one explicitly configured NOTIFY destination. No NS lookup or
// arbitrary target discovery is performed by this package.
type Target struct {
	Address netip.AddrPort
	KeyName string
}

// ExchangeFunc can inject a controlled transport for tests. Its implementation
// must verify response TSIG exactly as dns.Client.ExchangeContext does; the
// notifier additionally rejects a response that has no TSIG.
type ExchangeFunc func(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)

// NotifyOptions configures authenticated change notifications. Zero Enabled
// disables sending. Keys are copied and validated by NewNotifier.
type NotifyOptions struct {
	// Algorithm defaults to HMAC-SHA256. Set HMAC-SHA1 only for legacy peers.
	Algorithm string
	Enabled   bool
	Secrets   map[string]string
	Clock     timeshim.Clock
	// Timeout bounds one exchange. Zero selects five seconds.
	Timeout  time.Duration
	Exchange ExchangeFunc
}

// Notifier sends one request at a time to an explicit secondary. Scheduling,
// retry policy and coalescing of multiple updates belong to the caller.
type Notifier struct {
	algorithm string
	enabled   bool
	secrets   map[string]string
	clock     timeshim.Clock
	timeout   time.Duration
	exchange  ExchangeFunc
}

// NewNotifier creates an idle notifier. Its default transport uses UDP with
// HMAC-SHA256 TSIG; cancellation and timeout are carried in the context.
func NewNotifier(options NotifyOptions) (*Notifier, error) {
	var err error
	options.Algorithm, err = tsig.Algorithm(options.Algorithm)
	if err != nil {
		return nil, ErrConfig
	}
	secrets, err := copySecrets(options.Secrets)
	if err != nil {
		return nil, err
	}
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Timeout < 0 || options.Enabled && len(secrets) == 0 {
		return nil, ErrConfig
	}
	notifier := &Notifier{algorithm: options.Algorithm, enabled: options.Enabled, secrets: secrets, clock: timeshim.Or(options.Clock), timeout: options.Timeout, exchange: options.Exchange}
	if notifier.exchange == nil {
		client := &dns.Client{Net: "udp", Timeout: options.Timeout, TsigSecret: secrets}
		notifier.exchange = client.ExchangeContext
	}
	return notifier, nil
}

// Notify announces a committed default generation to one secondary. The target
// must identify a numeric IP address, port and an already configured TSIG key.
func (n *Notifier) Notify(ctx context.Context, snapshot *Snapshot, target Target) error {
	key, err := dnsname.Canonical(target.KeyName)
	if err != nil || !n.enabled || snapshot == nil || snapshot.soa == nil || !target.Address.IsValid() || target.Address.Port() == 0 || target.Address.Addr().IsUnspecified() || target.Address.Addr().IsMulticast() || target.Address.Addr().Zone() != "" || n.secrets[key] == "" {
		return fmt.Errorf("%w: notify target or disabled notifier", ErrConfig)
	}
	request := new(dns.Msg)
	request.SetNotify(snapshot.origin)
	request.Answer = []dns.RR{dns.Copy(snapshot.soa)}
	request.SetTsig(key, n.algorithm, 300, n.clock.Now().Unix())
	bounded, cancel := timeshim.WithTimeout(ctx, n.clock, n.timeout)
	defer cancel()
	response, _, err := n.exchange(bounded, request, target.Address.String())
	if err != nil {
		return err
	}
	if response == nil || !response.Response || response.Id != request.Id || response.Opcode != dns.OpcodeNotify || response.Rcode != dns.RcodeSuccess || len(response.Question) != 1 || response.Question[0].Qtype != request.Question[0].Qtype || response.Question[0].Qclass != request.Question[0].Qclass || !sameName(response.Question[0].Name, snapshot.origin) || !validRecordTypes(response) {
		return ErrResponse
	}
	sig := response.IsTsig()
	if sig == nil || sig.MAC == "" || !sameName(sig.Hdr.Name, key) || dns.CanonicalName(sig.Algorithm) != n.algorithm || sig.Error != 0 {
		return fmt.Errorf("%w: missing or unexpected response TSIG", ErrResponse)
	}
	return nil
}
