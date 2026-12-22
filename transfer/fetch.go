package transfer

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// DialFunc opens only a caller-specified transfer endpoint. Inject it for tests
// or to apply an application's outbound network policy.
type DialFunc func(context.Context, string, string) (net.Conn, error)

// FetchOptions configures authenticated AXFR and IXFR imports. Its zero value is
// disabled. Limits bounds data and duration; no background refresh is scheduled.
type FetchOptions struct {
	// Algorithm defaults to HMAC-SHA256. Set HMAC-SHA1 only for legacy peers.
	Algorithm string
	Enabled   bool
	Secrets   map[string]string
	Clock     timeshim.Clock
	Limits    Limits
	Dial      DialFunc
}

// Fetcher retrieves a complete default snapshot from an explicitly authorized
// primary. It never publishes the result automatically.
type Fetcher struct {
	options FetchOptions
	slots   chan struct{}
}

// NewFetcher validates the import settings and copies all secrets.
func NewFetcher(options FetchOptions) (*Fetcher, error) {
	var err error
	options.Algorithm, err = tsig.Algorithm(options.Algorithm)
	if err != nil {
		return nil, ErrConfig
	}
	secrets, err := copySecrets(options.Secrets)
	if err != nil {
		return nil, err
	}
	limits, err := normalizeLimits(options.Limits)
	if err != nil {
		return nil, err
	}
	if options.Enabled && len(secrets) == 0 {
		return nil, ErrConfig
	}
	options.Secrets, options.Limits = secrets, limits
	options.Clock = timeshim.Or(options.Clock)
	if options.Dial == nil {
		dialer := &net.Dialer{Timeout: min(limits.Duration, 5*time.Second)}
		options.Dial = dialer.DialContext
	}
	return &Fetcher{options: options, slots: make(chan struct{}, limits.Concurrent)}, nil
}

// FetchAXFR retrieves a TSIG-authenticated full image over TCP. The caller must
// compare it, authorize migration, durably store it and publish it separately.
func (f *Fetcher) FetchAXFR(ctx context.Context, origin string, target Target) (*Snapshot, error) {
	origin, err := dnsname.Canonical(origin)
	if err != nil {
		return nil, ErrConfig
	}
	return f.fetch(ctx, origin, nil, target)
}

// FetchIXFR asks a primary for changes since base. It returns base itself if
// the SOA is current, or a new snapshot after a complete incremental or full
// response. Older and unordered primary serials return ErrSerial. The caller
// owns durable storage and publication of the result.
func (f *Fetcher) FetchIXFR(ctx context.Context, base *Snapshot, target Target) (*Snapshot, error) {
	if base == nil || base.soa == nil {
		return nil, ErrSnapshot
	}
	if len(base.body)+1 > f.options.Limits.Records || base.bytes > f.options.Limits.Bytes {
		return nil, ErrLimit
	}
	return f.fetch(ctx, base.origin, base, target)
}

func (f *Fetcher) fetch(ctx context.Context, origin string, base *Snapshot, target Target) (*Snapshot, error) {
	key, err := dnsname.Canonical(target.KeyName)
	if err != nil || !f.options.Enabled || !target.Address.IsValid() || target.Address.Port() == 0 || target.Address.Addr().IsUnspecified() || target.Address.Addr().IsMulticast() || target.Address.Addr().Zone() != "" || f.options.Secrets[key] == "" {
		return nil, ErrConfig
	}
	select {
	case f.slots <- struct{}{}:
		defer func() { <-f.slots }()
	default:
		return nil, ErrLimit
	}
	bounded, cancel := timeshim.WithTimeout(ctx, f.options.Clock, f.options.Limits.Duration)
	defer cancel()
	conn, err := f.options.Dial(bounded, "tcp", target.Address.String())
	if err != nil {
		return nil, err
	}
	stopClose := context.AfterFunc(bounded, func() { closeConnection(conn) })
	defer stopClose()
	defer closeConnection(conn)
	request := new(dns.Msg)
	if base == nil {
		request.SetAxfr(origin)
	} else {
		request.SetIxfr(origin, base.Serial(), base.soa.Ns, base.soa.Mbox)
		request.Ns[0] = dns.Copy(base.soa)
	}
	request.SetTsig(key, f.options.Algorithm, 300, f.options.Clock.Now().Unix())
	secret := f.options.Secrets[key]
	raw, mac, err := dns.TsigGenerate(request, secret, "", false)
	if err != nil {
		return nil, err
	}
	transport := &dns.Conn{Conn: conn}
	if _, err = transport.Write(raw); err != nil {
		return nil, err
	}
	stream := incoming{origin: origin, base: base, limits: f.options.Limits}
	var pending []byte
	unsigned := 0
	var signedAt uint64
	for first := true; ; first = false {
		if err = bounded.Err(); err != nil {
			return nil, err
		}
		var prefix [2]byte
		if _, err = io.ReadFull(conn, prefix[:]); err != nil {
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(prefix[:]))
		if size > stream.limits.MessageBytes || int64(size) > stream.limits.Bytes-stream.wireBytes {
			return nil, ErrLimit
		}
		raw = make([]byte, size)
		if _, err = io.ReadFull(conn, raw); err != nil {
			return nil, err
		}
		var reply dns.Msg
		if err = reply.Unpack(raw); err != nil {
			return nil, err
		}
		sig := reply.IsTsig()
		for i, rr := range reply.Extra {
			if rr.Header().Rrtype == dns.TypeTSIG && i != len(reply.Extra)-1 {
				return nil, ErrResponse
			}
		}
		if sig == nil {
			unsigned++
			// RFC 8945 section 5.3.1 permits up to 99 intervening frames.
			if first || unsigned > 99 {
				return nil, ErrResponse
			}
			pending = append(pending, raw...)
		} else {
			if sig.TimeSigned < signedAt || sig.Error != 0 || !sameName(sig.Hdr.Name, key) || dns.CanonicalName(sig.Algorithm) != f.options.Algorithm || sig.Fudge == 0 || sig.Fudge > 300 || int(sig.MACSize) != tsig.Size(sig.Algorithm) {
				return nil, ErrResponse
			}
			if err = dns.TsigVerifyWithProvider(raw, tsig.Verifier{Secret: secret, Intervening: pending}, mac, !first); err != nil {
				return nil, err
			}
			signedAt = sig.TimeSigned
			mac = sig.MAC
			pending = pending[:0]
			unsigned = 0
		}
		if !reply.Response || reply.Truncated || reply.Id != request.Id || reply.Opcode != dns.OpcodeQuery ||
			reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 || len(reply.Question) > 1 ||
			first && len(reply.Question) == 0 {
			return nil, ErrResponse
		}
		if len(reply.Question) == 1 {
			q := reply.Question[0]
			if !sameName(q.Name, origin) || q.Qclass != dns.ClassINET || q.Qtype != request.Question[0].Qtype {
				return nil, ErrResponse
			}
		}
		snapshot, receiveErr := stream.receive(reply.Answer, len(raw))
		if receiveErr != nil {
			return nil, receiveErr
		}
		if snapshot != nil {
			if sig == nil {
				return nil, ErrResponse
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
