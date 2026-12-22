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

	"github.com/miekg/dns"
)

func TestFetchIXFR(t *testing.T) {
	for _, mode := range []string{"incremental", "current", "full", "wrap"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				handler, server, clock := testHandler(t, 150, time.Now())
				store := handler.config.Store
				base, ok := store.Load("example.test.")
				if !ok {
					t.Fatal("missing base")
				}
				switch mode {
				case "incremental":
					for _, next := range []*Snapshot{testSnapshot(t, 11, 1), testSnapshot(t, 12, 85)} {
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
					result <- serveTestIXFR(peer, server, base)
				}()
				target := Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."}
				fetcher, err := NewFetcher(FetchOptions{
					Enabled: true, Clock: clock, Secrets: handler.Secrets(),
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

func serveTestIXFR(peer net.Conn, server *dns.Server, base *Snapshot) error {
	conn := &dns.Conn{Conn: peer}
	transport := &dns.Transfer{Conn: conn, TsigSecret: server.TsigSecret}
	request, err := transport.ReadMsg()
	if err != nil {
		return err
	}
	serial, ok := requestSerial(request, base.origin)
	if !ok || serial != base.Serial() || request.Question[0].Qtype != dns.TypeIXFR {
		return ErrResponse
	}
	sig := request.IsTsig()
	if sig == nil {
		return ErrResponse
	}
	writer := newRecordingWriter()
	writer.secret, writer.mac = testSecret(), sig.MAC
	server.Handler.ServeDNS(writer, request)
	for _, wire := range writer.wire {
		if _, err = conn.Write(wire); err != nil {
			return err
		}
	}
	return nil
}

func TestIncomingIXFRBoundaries(t *testing.T) {
	base := testSnapshot(t, 3, 1)
	next := testSnapshot(t, 4, 2)
	final := testSnapshot(t, 5, 3)
	limits, err := normalizeLimits(Limits{})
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
		{"inconsistent current", []dns.RR{base.soa, base.body[0]}, ErrResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := incoming{origin: base.origin, base: base, limits: limits}
			if got, receiveErr := input.receive(tc.records, 512); got != nil || !errors.Is(receiveErr, tc.want) {
				t.Fatalf("got %v, %v, want %v", got, receiveErr, tc.want)
			}
		})
	}
	for _, limit := range []Limits{{Records: 7, Bytes: limits.Bytes}, {Records: 8, Bytes: 511}} {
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
					Enabled: true, Secrets: map[string]string{target.KeyName: testSecret()},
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

func TestReceiveMessageBudget(t *testing.T) {
	in := incoming{origin: "example.test.", limits: Limits{Records: 4, Bytes: 4096, MessageBytes: 2048}}
	if _, err := in.receive([]dns.RR{testSnapshot(t, 10, 0).soa}, 2049); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}

func TestFetchSparseChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		target := Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "transfer.example."}
		f, err := NewFetcher(FetchOptions{Enabled: true, Secrets: map[string]string{target.KeyName: testSecret()}, Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }})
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
