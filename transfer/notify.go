package transfer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// Target is one explicitly configured remote server. No NS lookup or
// arbitrary target discovery is performed by this package.
type Target struct {
	Address netip.AddrPort
	// KeyName selects the TSIG key that signs requests and verifies replies.
	KeyName string
	// Unsigned exchanges messages without a key, for a peer that authorizes by
	// source address alone. KeyName must then be empty. Anyone on the network
	// path can forge the replies.
	Unsigned bool
}

// resolve validates a target and selects its credential.
func (t Target) resolve(keys transaction.Keyring) (string, transaction.Credential, error) {
	address := t.Address.Addr()
	if !t.Address.IsValid() || t.Address.Port() == 0 || address.IsUnspecified() || address.IsMulticast() || address.Zone() != "" || t.Unsigned != (t.KeyName == "") {
		return "", transaction.Credential{}, fmt.Errorf("%w: target", ErrConfig)
	}
	if t.Unsigned {
		return "", transaction.Credential{}, nil
	}
	name, err := dnsname.Canonical(t.KeyName)
	credential, known := keys[name]
	if err != nil || !known {
		return "", transaction.Credential{}, fmt.Errorf("%w: target key", ErrConfig)
	}
	return name, credential, nil
}

// ExchangeFunc can inject a controlled transport for tests. Its implementation
// must verify the MAC of a response exactly as dns.Client.ExchangeContext does.
// The notifier then checks the key and the time with its own clock, and ignores
// dns.ErrTime if the response comes with it.
type ExchangeFunc func(context.Context, *dns.Msg, string) (*dns.Msg, time.Duration, error)

// NotifyOptions configures change notifications.
type NotifyOptions struct {
	Keys  []tsig.Key
	Clock timeshim.Clock
	// Timeout bounds one exchange. Zero selects five seconds.
	Timeout  time.Duration
	Exchange ExchangeFunc
}

// Notifier sends one request at a time to an explicit secondary. Scheduling,
// retry policy and coalescing of multiple updates belong to the caller. It is
// immutable; create another one to change its keys.
type Notifier struct {
	keys     transaction.Keyring
	clock    timeshim.Clock
	timeout  time.Duration
	exchange ExchangeFunc
}

// NewNotifier creates an idle notifier. Its default transport uses UDP;
// cancellation and timeout are carried in the context.
func NewNotifier(options NotifyOptions) (*Notifier, error) {
	keys, err := newKeyring(options.Keys)
	if err != nil {
		return nil, err
	}
	if options.Timeout == 0 {
		options.Timeout = 5 * time.Second
	}
	if options.Timeout < 0 {
		return nil, ErrConfig
	}
	notifier := &Notifier{keys: keys, clock: timeshim.Or(options.Clock), timeout: options.Timeout, exchange: options.Exchange}
	if notifier.exchange == nil {
		secrets := make(map[string]string, len(keys))
		for name, credential := range keys {
			secrets[name] = credential.Secret
		}
		client := &dns.Client{Net: "udp", Timeout: options.Timeout, TsigSecret: secrets}
		notifier.exchange = func(ctx context.Context, request *dns.Msg, address string) (*dns.Msg, time.Duration, error) {
			conn, dialErr := client.DialContext(ctx, address)
			if dialErr != nil {
				return nil, 0, dialErr
			}
			defer closeConnection(conn)
			// The client itself only honors deadlines.
			defer context.AfterFunc(ctx, func() { closeConnection(conn) })()
			response, elapsed, exchangeErr := client.ExchangeWithConnContext(ctx, request, conn)
			if ctx.Err() != nil {
				exchangeErr = ctx.Err()
			}
			return response, elapsed, exchangeErr
		}
	}
	return notifier, nil
}

// Notify announces a committed default generation to one secondary.
func (n *Notifier) Notify(ctx context.Context, snapshot *Snapshot, target Target) error {
	key, credential, err := target.resolve(n.keys)
	if err != nil {
		return err
	}
	if snapshot == nil || snapshot.soa == nil {
		return ErrSnapshot
	}
	request := new(dns.Msg)
	request.SetNotify(snapshot.origin)
	request.Answer = []dns.RR{dns.Copy(snapshot.soa)}
	if !target.Unsigned {
		request.SetTsig(key, credential.Algorithm, 300, n.clock.Now().Unix())
	}
	bounded, cancel := deadline.WithTimeout(ctx, n.clock, n.timeout)
	defer cancel()
	response, _, err := n.exchange(bounded, request, target.Address.String())
	err = transaction.IgnoreSystemClock(err)
	if response != nil && slices.ContainsFunc([]error{dns.ErrAuth, dns.ErrSig, dns.ErrKeyAlg, dns.ErrSecret}, func(e error) bool { return errors.Is(err, e) }) {
		if refused := transaction.CheckReply(response.IsTsig(), key, credential, n.clock.Now()); refused != nil {
			err = refused
		}
		return fmt.Errorf("%w: %w", ErrAuthentication, err)
	}
	if err != nil {
		return err
	}
	if response == nil || !response.Response || response.Id != request.Id || response.Opcode != dns.OpcodeNotify || len(response.Question) != 1 || response.Question[0].Qtype != request.Question[0].Qtype || response.Question[0].Qclass != request.Question[0].Qclass || !sameName(response.Question[0].Name, snapshot.origin) || !validRecordTypes(response) || transaction.Sections(response) != 0 {
		return ErrResponse
	}
	if !target.Unsigned {
		if err = transaction.CheckReply(response.IsTsig(), key, credential, n.clock.Now()); err != nil {
			return fmt.Errorf("%w: %w", ErrAuthentication, err)
		}
	}
	if response.Rcode != dns.RcodeSuccess {
		return RcodeError(response.Rcode)
	}
	return nil
}

func validRecordTypes(message *dns.Msg) bool {
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			if !rrcheck.TypeMatches(rr) {
				return false
			}
		}
	}
	return true
}
