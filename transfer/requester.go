package transfer

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// RequesterOptions configures single requests to a server.
type RequesterOptions struct {
	Keys  []tsig.Key
	Clock timeshim.Clock
	// Timeout bounds one exchange. Zero selects five seconds.
	Timeout time.Duration
	Dial    DialFunc
}

// Requester sends dynamic updates (RFC 2136), and queries with the same key,
// to an explicit server. It uses TCP: a lost or repeated datagram would leave
// open whether an update was made. Retries belong to the caller. It is
// immutable; create another one to change its keys.
type Requester struct {
	keys    transaction.Keyring
	clock   timeshim.Clock
	timeout time.Duration
	dial    DialFunc
}

// NewRequester creates an idle requester.
func NewRequester(options RequesterOptions) (*Requester, error) {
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
	r := &Requester{keys: keys, clock: timeshim.Or(options.Clock), timeout: options.Timeout, dial: options.Dial}
	if r.dial == nil {
		r.dial = new(net.Dialer).DialContext
	}
	return r, nil
}

// Exchange signs a copy of request with the key of target and returns the
// authenticated answer. An answer with another code than NOERROR is returned
// together with its RcodeError. Build an update with the methods of dns.Msg:
//
//	update := new(dns.Msg).SetUpdate("example.org.")
//	update.RemoveRRset([]dns.RR{address})
//	update.Insert([]dns.RR{address})
//
// After any other error it is unknown whether an update was made.
func (r *Requester) Exchange(ctx context.Context, request *dns.Msg, target Target) (*dns.Msg, error) {
	key, credential, err := target.resolve(r.keys)
	if err != nil {
		return nil, err
	}
	if len(request.Question) != 1 || request.Response || request.Opcode != dns.OpcodeUpdate && request.Opcode != dns.OpcodeQuery {
		return nil, fmt.Errorf("%w: request", ErrConfig)
	}
	request = request.Copy()
	if !target.Unsigned {
		request.SetTsig(key, credential.Algorithm, 300, r.clock.Now().Unix())
	}
	raw, mac, err := transaction.Pack(request, credential.Secret, "", false)
	if err != nil {
		return nil, err
	}
	bounded, cancel := deadline.WithTimeout(ctx, r.clock, r.timeout)
	defer cancel()
	raw, err = r.roundTrip(bounded, target.Address.String(), raw)
	if err != nil {
		if bounded.Err() != nil {
			err = bounded.Err()
		}
		return nil, err
	}
	reply := new(dns.Msg)
	if err = reply.Unpack(raw); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResponse, err)
	}
	sig := reply.IsTsig()
	signatures := len(slices.DeleteFunc(slices.Clone(reply.Extra), func(rr dns.RR) bool { return rr.Header().Rrtype != dns.TypeTSIG }))
	switch {
	case signatures > 1, target.Unsigned && signatures != 0:
		return nil, ErrAuthentication
	case target.Unsigned:
	case sig == nil:
		return nil, fmt.Errorf("%w: unsigned %s", ErrAuthentication, dns.RcodeToString[reply.Rcode])
	default:
		if err = transaction.VerifyReply(raw, sig, key, credential, r.clock.Now(), mac, nil, false); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAuthentication, err)
		}
	}
	asked := request.Question[0]
	if !reply.Response || reply.Truncated || reply.Id != request.Id || reply.Opcode != request.Opcode || len(reply.Question) > 1 ||
		len(reply.Question) == 1 && (!sameName(reply.Question[0].Name, asked.Name) || reply.Question[0].Qtype != asked.Qtype || reply.Question[0].Qclass != asked.Qclass) {
		return nil, ErrResponse
	}
	if reply.Rcode != dns.RcodeSuccess {
		return reply, RcodeError(reply.Rcode)
	}
	return reply, nil
}

func (r *Requester) roundTrip(ctx context.Context, address string, raw []byte) ([]byte, error) {
	conn, err := r.dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer closeConnection(conn)
	defer context.AfterFunc(ctx, func() { closeConnection(conn) })()
	if _, err = (&dns.Conn{Conn: conn}).Write(raw); err != nil {
		return nil, err
	}
	var prefix [2]byte
	if _, err = io.ReadFull(conn, prefix[:]); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResponse, err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResponse, err)
	}
	return reply, nil
}
