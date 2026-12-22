package transfer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/djylb/authdns/internal/deadline"
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// DialFunc opens only a caller-specified transfer endpoint. Inject it for tests
// or to apply an application's outbound network policy.
type DialFunc func(context.Context, string, string) (net.Conn, error)

// FetchLimits bounds one Fetcher. Zero values choose 2 concurrent transfers, and
// 1,000,000 records, 64 MiB of messages and 30 seconds per transfer. Messages of
// every size that DNS permits are accepted.
type FetchLimits struct {
	Concurrent int
	Records    int
	Bytes      int64
	Duration   time.Duration
}

func (l FetchLimits) normalized() (FetchLimits, error) {
	if l.Concurrent == 0 {
		l.Concurrent = 2
	}
	if l.Records == 0 {
		l.Records = 1000000
	}
	if l.Bytes == 0 {
		l.Bytes = 64 << 20
	}
	if l.Duration == 0 {
		l.Duration = 30 * time.Second
	}
	if l.Concurrent < 1 || l.Records < 2 || l.Bytes < 1 || l.Duration <= 0 {
		return FetchLimits{}, ErrConfig
	}
	return l, nil
}

// FetchOptions configures AXFR and IXFR imports. No background refresh is
// scheduled.
type FetchOptions struct {
	Keys   []tsig.Key
	Clock  timeshim.Clock
	Limits FetchLimits
	Dial   DialFunc
}

// Fetcher retrieves a complete default snapshot from an explicitly authorized
// primary. It never publishes the result automatically. It is immutable;
// create another one to change its keys.
type Fetcher struct {
	keys   transaction.Keyring
	clock  timeshim.Clock
	dial   DialFunc
	limits FetchLimits
	slots  chan struct{}
}

// NewFetcher validates the import settings and copies all keys.
func NewFetcher(options FetchOptions) (*Fetcher, error) {
	keys, err := newKeyring(options.Keys)
	if err != nil {
		return nil, err
	}
	limits, err := options.Limits.normalized()
	if err != nil {
		return nil, err
	}
	f := &Fetcher{keys: keys, clock: timeshim.Or(options.Clock), dial: options.Dial, limits: limits, slots: make(chan struct{}, limits.Concurrent)}
	if f.dial == nil {
		dialer := &net.Dialer{Timeout: min(limits.Duration, 5*time.Second)}
		f.dial = dialer.DialContext
	}
	return f, nil
}

// FetchAXFR retrieves a full image over TCP. The caller must
// compare it, authorize migration, durably store it and publish it separately.
func (f *Fetcher) FetchAXFR(ctx context.Context, origin string, target Target) (*Snapshot, error) {
	origin, err := dnsname.Canonical(origin)
	if err != nil {
		return nil, ErrConfig
	}
	return f.fetch(ctx, origin, nil, target, dns.TypeAXFR)
}

// FetchIXFR asks a primary for changes since base. It returns base itself if
// a single SOA confirms the version or a full response has identical content.
// A full image with the same serial and different content returns ErrSerialConflict.
// If the primary does not recognize IXFR, the fetcher checks its SOA before
// requesting AXFR. Refusals and unusable changes also allow one full transfer.
// Older and unordered primary serials return ErrSerial, including on fallback.
// The caller owns durable storage and publication of the result.
func (f *Fetcher) FetchIXFR(ctx context.Context, base *Snapshot, target Target) (*Snapshot, error) {
	if base == nil || base.soa == nil {
		return nil, ErrSnapshot
	}
	snapshot, err := f.fetch(ctx, base.origin, base, target, dns.TypeIXFR)
	incremental := errors.Is(err, ErrResponse) || errors.Is(err, ErrSnapshot) || errors.Is(err, ErrLimit)
	if !incremental || errors.Is(err, ErrAuthentication) || ctx.Err() != nil {
		return snapshot, err
	}
	// RFC 1995 section 2 recommends polling the SOA when IXFR is unknown.
	// Use the same bounded TCP transport and authentication as the transfer.
	if errors.Is(err, RcodeError(dns.RcodeNotImplemented)) || errors.Is(err, RcodeError(dns.RcodeFormatError)) {
		current, probeErr := f.fetch(ctx, base.origin, base, target, dns.TypeSOA)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if current != nil || errors.Is(probeErr, ErrSerial) || errors.Is(probeErr, ErrAuthentication) {
			return current, probeErr
		}
	}
	snapshot, full := f.fetch(ctx, base.origin, nil, target, dns.TypeAXFR)
	if full == nil {
		snapshot, full = base.Reconcile(snapshot)
	}
	if full != nil {
		return nil, fmt.Errorf("%w; full transfer after: %w", full, err)
	}
	return snapshot, nil
}

func (f *Fetcher) fetch(ctx context.Context, origin string, base *Snapshot, target Target, qtype uint16) (*Snapshot, error) {
	key, credential, err := target.resolve(f.keys)
	if err != nil {
		return nil, err
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		return nil, exceeded("concurrent transfers")
	}
	bounded, cancel := deadline.WithTimeout(ctx, f.clock, f.limits.Duration)
	defer cancel()
	conn, err := f.dial(bounded, "tcp", target.Address.String())
	if err != nil {
		return nil, err
	}
	stopClose := context.AfterFunc(bounded, func() { closeConnection(conn) })
	defer stopClose()
	defer closeConnection(conn)
	request := new(dns.Msg)
	switch qtype {
	case dns.TypeAXFR:
		request.SetAxfr(origin)
	case dns.TypeSOA:
		request.SetQuestion(origin, dns.TypeSOA)
		request.RecursionDesired = false
	case dns.TypeIXFR:
		request.SetIxfr(origin, base.Serial(), base.soa.Ns, base.soa.Mbox)
		request.Ns[0] = dns.Copy(base.soa)
	}
	if !target.Unsigned {
		request.SetTsig(key, credential.Algorithm, 300, f.clock.Now().Unix())
	}
	raw, mac, err := transaction.Encode(request, credential.Secret, "", false, dns.MaxMsgSize)
	if err != nil {
		return nil, err
	}
	transport := &dns.Conn{Conn: conn}
	if _, err = transport.Write(raw); err != nil {
		return nil, err
	}
	stream := incoming{origin: origin, base: base, limits: f.limits}
	// broken classifies a stream that ended or cannot be parsed.
	broken := func(cause error) error {
		if contextErr := bounded.Err(); contextErr != nil {
			return contextErr
		}
		return fmt.Errorf("%w: %w", ErrResponse, cause)
	}
	var pending []byte
	unsigned := 0
	var signedAt uint64
	for first := true; ; first = false {
		if err = bounded.Err(); err != nil {
			return nil, err
		}
		var prefix [2]byte
		if _, err = io.ReadFull(conn, prefix[:]); err != nil {
			return nil, broken(err)
		}
		size := int(binary.BigEndian.Uint16(prefix[:]))
		if int64(size) > stream.limits.Bytes-stream.wireBytes {
			return nil, exceeded("bytes")
		}
		raw = make([]byte, size)
		if _, err = io.ReadFull(conn, raw); err != nil {
			return nil, broken(err)
		}
		var reply dns.Msg
		if err = reply.Unpack(raw); err != nil {
			return nil, broken(err)
		}
		sig := reply.IsTsig()
		for i, rr := range reply.Extra {
			if rr.Header().Rrtype == dns.TypeTSIG && i != len(reply.Extra)-1 {
				return nil, ErrAuthentication
			}
		}
		switch {
		case target.Unsigned:
			if sig != nil {
				return nil, ErrAuthentication
			}
		case sig == nil:
			unsigned++
			// RFC 8945 section 5.3.1 permits up to 99 intervening frames.
			if first || unsigned > 99 {
				return nil, fmt.Errorf("%w: unsigned %s", ErrAuthentication, dns.RcodeToString[reply.Rcode])
			}
			pending = append(pending, raw...)
		default:
			if err = transaction.VerifyReply(raw, sig, key, credential, f.clock.Now(), mac, pending, !first); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrAuthentication, err)
			}
			if sig.TimeSigned < signedAt {
				return nil, fmt.Errorf("%w: time went backwards", ErrAuthentication)
			}
			signedAt = sig.TimeSigned
			mac = sig.MAC
			pending = pending[:0]
			unsigned = 0
		}
		if reply.Response && reply.Id == request.Id && reply.Rcode != dns.RcodeSuccess {
			return nil, RcodeError(reply.Rcode)
		}
		if !reply.Response || reply.Truncated || reply.Id != request.Id || reply.Opcode != dns.OpcodeQuery ||
			len(reply.Answer) == 0 || len(reply.Question) > 1 || first && len(reply.Question) == 0 {
			return nil, ErrResponse
		}
		if len(reply.Question) == 1 {
			q := reply.Question[0]
			if !sameName(q.Name, origin) || q.Qclass != dns.ClassINET || q.Qtype != request.Question[0].Qtype {
				return nil, ErrResponse
			}
		}
		if qtype == dns.TypeSOA && (!reply.Authoritative || len(reply.Answer) != 1) {
			return nil, ErrResponse
		}
		snapshot, receiveErr := stream.receive(reply.Answer, len(raw))
		if receiveErr != nil {
			return nil, receiveErr
		}
		// A newer SOA alone leaves the snapshot nil and calls for AXFR.
		if snapshot != nil || qtype == dns.TypeSOA {
			if sig == nil && !target.Unsigned {
				return nil, ErrAuthentication
			}
			if err = bounded.Err(); err != nil {
				return nil, err
			}
			return snapshot, nil
		}
	}
}

func closeConnection(conn net.Conn) {
	if err := conn.Close(); err != nil {
		return
	}
}

func importedSnapshot(origin string, records []dns.RR) (*Snapshot, error) {
	if len(records) < 2 {
		return nil, fmt.Errorf("%w: incomplete AXFR", ErrResponse)
	}
	first, firstOK := records[0].(*dns.SOA)
	last, lastOK := records[len(records)-1].(*dns.SOA)
	if !firstOK || !lastOK || first == nil || last == nil || !equalSOA(first, last) || !sameName(first.Hdr.Name, origin) {
		return nil, fmt.Errorf("%w: inconsistent closing SOA", ErrResponse)
	}
	return NewSnapshot(origin, records[:len(records)-1])
}
