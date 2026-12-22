package transfer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestFetchIXFR(t *testing.T) {
	for _, mode := range []string{"incremental", "current", "full", "wrap"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				handler, clock := testHandler(t, 150, time.Now().AddDate(9, 0, 0))
				store := handler.config.Store
				base, ok := store.Load("example.test.")
				if !ok {
					t.Fatal("missing base")
				}
				switch mode {
				case "incremental":
					for _, next := range []*Snapshot{testSnapshot(t, 11, 140), testSnapshot(t, 12, 145)} {
						if err := store.Publish(next); err != nil {
							t.Fatal(err)
						}
					}
				case "full":
					base = testSnapshot(t, 9, 1)
				case "wrap":
					store.Remove(base.origin)
					base = testSnapshot(t, math.MaxUint32, 1)
					if err := store.Publish(base); err != nil {
						t.Fatal(err)
					}
					if err := store.Publish(testSnapshot(t, 0, 150)); err != nil {
						t.Fatal(err)
					}
				}
				want, _ := store.Load(base.origin)
				before := base.Records()
				client, peer := net.Pipe()
				result := make(chan error, 1)
				go func() {
					defer closeConnection(peer)
					result <- serveTestIXFR(t.Context(), peer, handler, base)
				}()
				target := Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."}
				fetcher, err := NewFetcher(FetchOptions{
					Clock: clock, Keys: testKeys(),
					Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil },
				})
				if err != nil {
					t.Fatal(err)
				}
				got, err := fetcher.FetchIXFR(t.Context(), base, target)
				if err != nil {
					t.Fatal(err)
				}
				if err = <-result; err != nil {
					t.Fatal(err)
				}
				if !slices.EqualFunc(got.Records(), want.Records(), dns.IsDuplicate) ||
					!slices.EqualFunc(before, base.Records(), dns.IsDuplicate) || (got == base) != (mode == "current") {
					t.Fatal("unexpected transfer result or modified base")
				}
			})
		})
	}
}

func serveTestIXFR(ctx context.Context, peer net.Conn, handler *Handler, base *Snapshot) error {
	conn := &dns.Conn{Conn: peer}
	raw, err := conn.ReadMsgHeader(nil)
	if err != nil {
		return err
	}
	request := new(dns.Msg)
	if err = request.Unpack(raw); err != nil {
		return err
	}
	serial, ok := requestSerial(request, base.origin)
	if !ok || serial != base.Serial() || request.Question[0].Qtype != dns.TypeIXFR {
		return ErrResponse
	}
	return handler.Stream(ctx, raw, testPeer(), func(frame []byte) error {
		_, writeErr := conn.Write(frame)
		return writeErr
	})
}

func TestIncomingIXFRBoundaries(t *testing.T) {
	base := testSnapshot(t, 3, 1)
	next := testSnapshot(t, 4, 2)
	final := testSnapshot(t, 5, 3)
	limits, err := FetchLimits{}.normalized()
	if err != nil {
		t.Fatal(err)
	}
	valid := []dns.RR{final.soa, base.soa, next.soa, next.body[3], next.soa, final.soa, final.body[4], final.soa}
	stream := incoming{origin: base.origin, base: base, limits: limits}
	for i, rr := range valid {
		got, receiveErr := stream.receive([]dns.RR{rr}, dns.Len(rr))
		if receiveErr != nil || (got != nil) != (i == len(valid)-1) {
			t.Fatalf("record %d: %v, %v", i, got, receiveErr)
		}
	}
	for _, tc := range []struct {
		name    string
		records []dns.RR
		want    error
	}{
		{"rollback", []dns.RR{testSnapshot(t, 2, 1).soa}, ErrSerial},
		{"ambiguous", []dns.RR{testSnapshot(t, 3+1<<31, 1).soa}, ErrSerial},
		{"wrong base", []dns.RR{final.soa, next.soa, final.soa, final.soa}, ErrResponse},
		{"broken chain", []dns.RR{final.soa, base.soa, next.soa, base.soa, final.soa, final.soa}, ErrResponse},
		{"missing deletion", []dns.RR{final.soa, base.soa, next.body[3], final.soa, final.soa}, ErrResponse},
		{"duplicate addition", []dns.RR{final.soa, base.soa, final.soa, base.body[0], final.soa}, ErrResponse},
		{"trailing records", append(slices.Clone(valid), base.body[0]), ErrResponse},
		{"delta at same serial", []dns.RR{base.soa, base.soa}, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := incoming{origin: base.origin, base: base, limits: limits}
			if got, receiveErr := input.receive(tc.records, 512); got != nil || !errors.Is(receiveErr, tc.want) {
				t.Fatalf("got %v, %v, want %v", got, receiveErr, tc.want)
			}
		})
	}
	for _, limit := range []FetchLimits{{Records: 7, Bytes: limits.Bytes}, {Records: 8, Bytes: 511}} {
		input := incoming{origin: base.origin, base: base, limits: limit}
		if got, receiveErr := input.receive(valid, 512); got != nil || !errors.Is(receiveErr, ErrLimit) {
			t.Fatalf("expected enforced limits, got %v, %v", got, receiveErr)
		}
	}
}

func TestFetchIXFRRejectsIncompleteOrUnauthenticatedStream(t *testing.T) {
	for _, mode := range []string{"interrupted", "unsigned", "wrong chain", "time reversal"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := testSnapshot(t, 10, 1)
				next := testSnapshot(t, 11, 2)
				client, peer := net.Pipe()
				target := Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."}
				fetcher, err := NewFetcher(FetchOptions{
					Keys: testKeys(),
					Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil },
				})
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					defer closeConnection(peer)
					conn := &dns.Conn{Conn: peer, TsigSecret: map[string]string{target.KeyName: testSecret()}}
					request, readErr := conn.ReadMsg()
					if readErr != nil {
						t.Error(readErr)
						return
					}
					reply := new(dns.Msg).SetReply(request)
					reply.Authoritative = true
					reply.Answer = []dns.RR{next.soa, base.soa, next.soa, next.body[3]}
					reply.SetTsig(target.KeyName, dns.HmacSHA256, 300, time.Now().Unix())
					raw, mac, signErr := dns.TsigGenerate(reply, testSecret(), request.IsTsig().MAC, false)
					if signErr != nil {
						t.Error(signErr)
						return
					}
					if _, writeErr := conn.Write(raw); writeErr != nil {
						t.Error(writeErr)
						return
					}
					if mode == "interrupted" {
						return
					}
					last := new(dns.Msg).SetReply(request)
					last.Authoritative = true
					last.Answer = []dns.RR{next.soa}
					if mode == "time reversal" {
						last.SetTsig(target.KeyName, dns.HmacSHA256, 300, time.Now().Unix()-1)
						frame, _, e := dns.TsigGenerate(last, testSecret(), mac, true)
						if e == nil {
							_, e = conn.Write(frame)
						}
						if e != nil {
							t.Error(e)
						}
						return
					}
					if mode == "wrong chain" {
						last.SetTsig(target.KeyName, dns.HmacSHA256, 300, time.Now().Unix())
					}
					if writeErr := conn.WriteMsg(last); writeErr != nil {
						t.Error(writeErr)
					}
				}()
				if got, fetchErr := fetcher.FetchIXFR(t.Context(), base, target); got != nil || fetchErr == nil {
					t.Fatalf("unexpected snapshot: %v, %v", got, fetchErr)
				}
			})
		})
	}
}

// One request that the primary cannot answer with changes gets a full image, but
// a failed authentication gets no second try.
func TestFetchFallsBackOnce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		answer    func(request *dns.Msg, reply *dns.Msg)
		secret    string
		dials     int
		want      error
		records   int
		serial    uint32
		identical bool
	}{
		{name: "refused", serial: 12, dials: 2, records: 5, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeRefused }},
		{name: "unchanged after refusal", identical: true, serial: 10, dials: 2, records: 4, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeRefused }},
		{name: "changed after refusal", serial: 10, dials: 2, want: ErrSerialConflict, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeRefused }},
		{name: "unordered after refusal", serial: 10 + 1<<31, dials: 2, want: ErrSerial, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeRefused }},
		{name: "unknown IXFR current SOA", serial: 10, dials: 2, records: 4, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeNotImplemented }},
		{name: "unknown IXFR newer SOA", serial: 12, dials: 3, records: 5, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeNotImplemented }},
		{name: "unknown IXFR older SOA", serial: 9, dials: 2, want: ErrSerial, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeNotImplemented }},
		{name: "foreign history", serial: 12, dials: 2, records: 5, answer: func(_, reply *dns.Msg) {
			next, other := testSnapshot(t, 12, 2), testSnapshot(t, 10, 9)
			reply.Answer = []dns.RR{next.soa, other.soa, other.body[len(other.body)-1], next.soa, next.soa}
		}},
		{name: "older image", serial: 9, dials: 2, want: ErrSerial, answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeServerFailure }},
		{name: "wrong key", serial: 12, dials: 1, want: ErrAuthentication, secret: base64.StdEncoding.EncodeToString(make([]byte, 32)), answer: func(_, reply *dns.Msg) { reply.Rcode = dns.RcodeRefused }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base := testSnapshot(t, 10, 1)
				clock := timeshim.NewFake(time.Now())
				full := testSnapshot(t, tc.serial, 2)
				if tc.identical {
					full = base
				}
				dials := 0
				serve := func(peer net.Conn) {
					defer closeConnection(peer)
					secret := tc.secret
					if secret == "" {
						secret = testSecret()
					}
					conn := &dns.Conn{Conn: peer, TsigSecret: map[string]string{testKey: testSecret()}}
					request, err := conn.ReadMsg()
					if err != nil {
						t.Error(err)
						return
					}
					reply := new(dns.Msg).SetReply(request)
					switch request.Question[0].Qtype {
					case dns.TypeIXFR:
						tc.answer(request, reply)
					case dns.TypeSOA:
						reply.Authoritative = true
						reply.Answer = []dns.RR{full.soa}
					case dns.TypeAXFR:
						reply.Answer = append(full.Records(), full.soa)
					}
					reply.SetTsig(testKey, dns.HmacSHA256, 300, clock.Now().Unix())
					raw, _, err := dns.TsigGenerate(reply, secret, request.IsTsig().MAC, false)
					if err == nil {
						_, err = conn.Write(raw)
					}
					if err != nil {
						t.Error(err)
					}
				}
				fetcher, err := NewFetcher(FetchOptions{Clock: clock, Keys: testKeys(), Dial: func(context.Context, string, string) (net.Conn, error) {
					client, peer := net.Pipe()
					dials++
					go serve(peer)
					return client, nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				got, err := fetcher.FetchIXFR(t.Context(), base, Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: testKey})
				if !errors.Is(err, tc.want) || dials != tc.dials || err == nil && (len(got.Records()) != tc.records || (got == base) != (tc.serial == base.Serial())) {
					t.Fatal(got, err, dials)
				}
			})
		})
	}
}

func TestFetchSparseChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		target := Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."}
		f, err := NewFetcher(FetchOptions{Keys: testKeys(), Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer closeConnection(peer)
			conn := &dns.Conn{Conn: peer, TsigSecret: map[string]string{target.KeyName: testSecret()}}
			req, e := conn.ReadMsg()
			if e != nil {
				t.Error(e)
				return
			}
			snap := testSnapshot(t, 10, 1)
			m := new(dns.Msg).SetReply(req)
			m.Answer = []dns.RR{snap.soa}
			m.SetTsig(target.KeyName, dns.HmacSHA256, 300, time.Now().Unix())
			first, mac, e := dns.TsigGenerate(m, testSecret(), req.IsTsig().MAC, false)
			if e != nil {
				t.Error(e)
				return
			}
			m = new(dns.Msg).SetReply(req)
			m.Answer = snap.body
			middle, e := m.Pack()
			if e != nil {
				t.Error(e)
				return
			}
			m = new(dns.Msg).SetReply(req)
			m.Answer = []dns.RR{snap.soa}
			last, e := m.Pack()
			if e != nil {
				t.Error(e)
				return
			}
			secret, _ := base64.StdEncoding.DecodeString(testSecret())
			h := hmac.New(sha256.New, secret)
			data, _ := hex.DecodeString(mac)
			h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(data))))
			h.Write(data)
			h.Write(middle)
			h.Write(last)
			stamp := uint64(time.Now().Unix())
			h.Write(binary.BigEndian.AppendUint64(nil, stamp)[2:])
			h.Write([]byte{1, 44})
			m.SetTsig(target.KeyName, dns.HmacSHA256, 300, int64(stamp))
			sig := m.IsTsig()
			sig.MAC = hex.EncodeToString(h.Sum(nil))
			sig.MACSize = 32
			last, e = m.Pack()
			if e != nil {
				t.Error(e)
				return
			}
			for _, frame := range [][]byte{first, middle, last} {
				if _, e = conn.Write(frame); e != nil {
					return
				}
			}
		}()
		if _, err = f.FetchAXFR(t.Context(), "example.test.", target); err != nil {
			t.Fatal(err)
		}
	})
}

func TestIncomingFullAtCurrentSerial(t *testing.T) {
	base := testSnapshot(t, 3, 1)
	limits, err := FetchLimits{}.normalized()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func([]dns.RR)
		want error
	}{
		{"canonical content", func(records []dns.RR) {
			records[1].(*dns.NS).Ns = "NS.EXAMPLE.TEST."
			slices.Reverse(records[1:])
		}, nil},
		{"changed TTL", func(records []dns.RR) { records[1].Header().Ttl++ }, ErrSerialConflict},
		{"changed data", func(records []dns.RR) { records[1].(*dns.NS).Ns = "other.example.test." }, ErrSerialConflict},
		{"changed SOA", func(records []dns.RR) { records[0].(*dns.SOA).Retry++ }, ErrSerialConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := incoming{origin: base.origin, base: base, limits: limits}
			records := base.Records()
			tc.edit(records)
			if got, receiveErr := in.receive(records, 512); got != nil || receiveErr != nil {
				t.Fatal("premature result", got, receiveErr)
			}
			got, receiveErr := in.receive(records[:1], 100)
			want := base
			if tc.want != nil {
				want = nil
			}
			if !errors.Is(receiveErr, tc.want) || got != want {
				t.Fatal(got, receiveErr)
			}
		})
	}
}
