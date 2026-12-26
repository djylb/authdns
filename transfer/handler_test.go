package transfer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func testSecret() string {
	return base64.StdEncoding.EncodeToString([]byte("deterministic-test-key-32-bytes!!"))
}

const testKey = "transfer.example."

func testKeys() []tsig.Key { return []tsig.Key{{Name: testKey, Secret: testSecret()}} }

func testPeer() netip.Addr { return netip.MustParseAddr("192.0.2.5") }

// collect runs one stream request and decodes its response messages.
func collect(t *testing.T, h *Handler, raw []byte, peer netip.Addr) []*dns.Msg {
	t.Helper()
	var messages []*dns.Msg
	if err := h.Stream(t.Context(), raw, peer, func(frame []byte) error {
		m := new(dns.Msg)
		messages = append(messages, m)
		return m.Unpack(frame)
	}); err != nil {
		t.Fatal(err)
	}
	return messages
}

func signedRequest(t *testing.T, qtype uint16, serial uint32, now time.Time) (*dns.Msg, []byte) {
	t.Helper()
	request := new(dns.Msg)
	request.SetQuestion("example.test.", qtype)
	request.RecursionDesired = false
	if qtype == dns.TypeIXFR {
		request.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET}, Ns: "ns.example.test.", Mbox: "hostmaster.example.test.", Serial: serial}}
	}
	if qtype == dns.TypeSOA {
		request.SetNotify("example.test.")
	}
	request.SetTsig("transfer.example.", dns.HmacSHA256, 300, now.Unix())
	raw, _, err := dns.TsigGenerate(request, testSecret(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = request.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	return request, raw
}

func testHandler(t *testing.T, count int, now time.Time) (*Handler, *timeshim.Fake) {
	t.Helper()
	clock := timeshim.NewFake(now)
	store := NewStore(StoreOptions{})
	if err := store.Publish(testSnapshot(t, 10, count)); err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{Store: store, Clock: clock, Policy: testPolicy(), Limits: Limits{MessageBytes: 2048}})
	if err != nil {
		t.Fatal(err)
	}
	return handler, clock
}

func testPolicy() Policy {
	return Policy{Keys: testKeys(), Peers: []Peer{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), KeyName: testKey, Zones: []string{"example.test."}}}}
}

func TestAuthorization(t *testing.T) {
	handler, clock := testHandler(t, 2, time.Unix(1700000000, 0))
	request, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	if got := collect(t, handler, raw, testPeer()); len(got) != 1 || got[0].Rcode != dns.RcodeSuccess || len(got[0].Answer) != 6 {
		t.Fatal("authorized AXFR")
	}
	if got := collect(t, handler, raw, netip.MustParseAddr("198.51.100.5")); got[0].Rcode != dns.RcodeRefused {
		t.Fatal("unlisted peer accepted")
	}
	forged := slices.Clone(raw)
	forged[13] ^= 0x20
	got := collect(t, handler, forged, testPeer())[0]
	if sig := got.IsTsig(); got.Rcode != dns.RcodeNotAuth || sig == nil || sig.Error != dns.RcodeBadSig || sig.TimeSigned == 0 || sig.MAC != "" {
		t.Fatal("failed authentication accepted")
	}
	request.Extra = nil
	unsigned, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if got = collect(t, handler, unsigned, testPeer())[0]; got.Rcode != dns.RcodeRefused || got.IsTsig() != nil {
		t.Fatal("unsigned request accepted")
	}
	if err = handler.SetPolicy(Policy{}); err != nil {
		t.Fatal(err)
	}
	got = collect(t, handler, raw, testPeer())[0]
	if sig := got.IsTsig(); got.Rcode != dns.RcodeNotAuth || sig == nil || sig.Error != dns.RcodeBadKey {
		t.Fatal("removed key accepted")
	}
}

func TestAccepts(t *testing.T) {
	for kind, want := range map[uint16]bool{dns.TypeA: false, dns.TypeAXFR: true, dns.TypeIXFR: true} {
		raw, err := new(dns.Msg).SetQuestion("example.test.", kind).Pack()
		if err != nil {
			t.Fatal(err)
		}
		if Accepts(raw) != want {
			t.Error(kind)
		}
		raw[2] |= 0x80
		if Accepts(raw) || Accepts(raw[:len(raw)-1]) {
			t.Error("response or truncated packet accepted")
		}
	}
	raw, err := new(dns.Msg).SetNotify("example.test.").Pack()
	if err != nil || !Accepts(raw) {
		t.Error("NOTIFY", err)
	}
}

func TestSourceOnlyPeer(t *testing.T) {
	handler, clock := testHandler(t, 150, time.Unix(1700000000, 0))
	policy := testPolicy()
	policy.Peers = []Peer{{Prefix: netip.MustParsePrefix("192.0.2.5/32"), SourceOnly: true, Zones: []string{"example.test."}}}
	if err := handler.SetPolicy(policy); err != nil {
		t.Fatal(err)
	}
	raw, err := new(dns.Msg).SetAxfr("example.test.").Pack()
	if err != nil {
		t.Fatal(err)
	}
	messages := collect(t, handler, raw, testPeer())
	records := 0
	for _, m := range messages {
		records += len(m.Answer)
		if m.IsTsig() != nil {
			t.Error("unsigned request got a signed reply")
		}
	}
	if len(messages) < 2 || records != 154 {
		t.Fatal(len(messages), records)
	}
	if got := collect(t, handler, raw, netip.MustParseAddr("192.0.2.6")); got[0].Rcode != dns.RcodeRefused {
		t.Fatal("other source accepted")
	}
	_, signed := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	if got := collect(t, handler, signed, testPeer()); got[0].Rcode != dns.RcodeSuccess || got[0].IsTsig() == nil {
		t.Fatal("signed request from a trusted source")
	}
	signed[13] ^= 0x20
	if got := collect(t, handler, signed, testPeer()); got[0].Rcode != dns.RcodeNotAuth {
		t.Fatal("a source-only peer bypassed TSIG verification")
	}
}

// A transfer in progress must finish with the credential it started with.
func TestPolicyChangeDuringTransfer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler, clock := testHandler(t, 150, time.Now())
		request, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
		mac := request.IsTsig().MAC
		messages, records := 0, 0
		err := handler.Stream(t.Context(), raw, testPeer(), func(frame []byte) error {
			if e := handler.SetPolicy(Policy{}); e != nil {
				return e
			}
			m := new(dns.Msg)
			if e := m.Unpack(frame); e != nil {
				return e
			}
			if len(frame) > 2048 || !m.Authoritative {
				t.Error("message bound or header")
			}
			if e := dns.TsigVerify(frame, testSecret(), mac, messages != 0); e != nil {
				return e
			}
			mac = m.IsTsig().MAC
			messages++
			records += len(m.Answer)
			return nil
		})
		if err != nil || messages < 2 || records != 154 || handler.Stats().Completed != 1 {
			t.Fatal(err, messages, records)
		}
		if got := collect(t, handler, raw, testPeer()); got[0].Rcode != dns.RcodeNotAuth {
			t.Fatal("new request used the old policy")
		}
	})
}

func TestTransferTimeAndConcurrencyBudgets(t *testing.T) {
	handler, clock := testHandler(t, 150, time.Unix(1700000000, 0))
	_, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	frames := 0
	err := handler.Stream(t.Context(), raw, testPeer(), func([]byte) error {
		frames++
		clock.Advance(30 * time.Second)
		return nil
	})
	if frames != 1 || !errors.Is(err, ErrLimit) || handler.Stats().Failed != 1 {
		t.Fatal("elapsed transfer limit was not enforced between chunks", err)
	}
	handler.slots <- struct{}{}
	handler.slots <- struct{}{}
	got := collect(t, handler, raw, testPeer())
	<-handler.slots
	<-handler.slots
	if got[0].Rcode != dns.RcodeServerFailure {
		t.Fatal("concurrency budget waited instead of refusing")
	}
}

func TestNotifyPacketInteroperability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler, clock := testHandler(t, 1, time.Now())
		notices := 0
		handler.config.OnNotify = func(ctx context.Context, notice Notice) error {
			if ctx.Err() != nil || notice.Origin != "example.test." || notice.Peer.String() != "192.0.2.5" {
				return errors.New("unexpected notice")
			}
			notices++
			return nil
		}
		request, raw := signedRequest(t, dns.TypeSOA, 0, clock.Now())
		response, err := handler.Packet(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
		if err != nil {
			t.Fatal(err)
		}
		if err = dns.TsigVerify(slices.Clone(response), testSecret(), request.IsTsig().MAC, false); err != nil {
			t.Fatal(err)
		}
		var message dns.Msg
		if err = message.Unpack(response); err != nil {
			t.Fatal(err)
		}
		if notices != 1 || message.Opcode != dns.OpcodeNotify || message.Rcode != dns.RcodeSuccess || handler.Stats().Notifies != 1 {
			t.Fatal("notification result")
		}
		request, raw = signedRequest(t, dns.TypeIXFR, 9, clock.Now())
		response, err = handler.Packet(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
		if err != nil {
			t.Fatal(err)
		}
		if err = dns.TsigVerify(slices.Clone(response), testSecret(), request.IsTsig().MAC, false); err != nil {
			t.Fatal(err)
		}
		if err = message.Unpack(response); err != nil {
			t.Fatal(err)
		}
		if len(message.Answer) != 1 || message.Answer[0].(*dns.SOA).Serial != 10 || message.Rcode != dns.RcodeSuccess {
			t.Fatal("packet IXFR current SOA")
		}
	})
}

func TestTransferDurations(t *testing.T) {
	if _, err := NewNotifier(NotifyOptions{Timeout: 2 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{Limits: Limits{Duration: time.Microsecond}}); err != nil {
		t.Fatal(err)
	}
}

func TestNotifierExplicitExchange(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	exchanges := 0
	notifier, err := NewNotifier(NotifyOptions{Clock: clock, Keys: testKeys(), Exchange: func(ctx context.Context, request *dns.Msg, endpoint string) (*dns.Msg, time.Duration, error) {
		exchanges++
		if ctx.Err() != nil || endpoint != "192.0.2.5:53" || request.IsTsig().TimeSigned != 1700000000 {
			return nil, 0, errors.New("incorrect notification")
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.SetTsig("transfer.example.", dns.HmacSHA256, 300, clock.Now().Unix())
		response.IsTsig().MAC, response.IsTsig().MACSize = strings.Repeat("00", 32), 32
		return response, 0, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = notifier.Notify(t.Context(), testSnapshot(t, 3, 0), Target{Address: netip.MustParseAddrPort("192.0.2.5:53"), KeyName: "transfer.example."}); err != nil || exchanges != 1 {
		t.Fatalf("notify: %v", err)
	}
	if err = notifier.Notify(t.Context(), testSnapshot(t, 3, 0), Target{}); !errors.Is(err, ErrConfig) || exchanges != 1 {
		t.Fatal("unconfigured target dispatched")
	}
}

func TestPolicyConfig(t *testing.T) {
	short := base64.StdEncoding.EncodeToString([]byte("short"))
	prefix := netip.MustParsePrefix("192.0.2.5/32")
	zones := []string{"example.test."}
	for name, policy := range map[string]Policy{
		"short key":       {Keys: []tsig.Key{{Name: testKey, Secret: short}}},
		"key encoding":    {Keys: []tsig.Key{{Name: testKey, Secret: strings.Repeat("!", 50)}}},
		"algorithm":       {Keys: []tsig.Key{{Name: testKey, Secret: testSecret(), Algorithm: "unknown."}}},
		"duplicate key":   {Keys: append(testKeys(), testKeys()...)},
		"unknown key":     {Peers: []Peer{{Prefix: prefix, KeyName: testKey, Zones: zones}}},
		"no key":          {Peers: []Peer{{Prefix: prefix, Zones: zones}}},
		"key with source": {Keys: testKeys(), Peers: []Peer{{Prefix: prefix, KeyName: testKey, SourceOnly: true, Zones: zones}}},
		"no zones":        {Peers: []Peer{{Prefix: prefix, SourceOnly: true}}},
		"host bits":       {Peers: []Peer{{Prefix: netip.MustParsePrefix("192.0.2.5/24"), SourceOnly: true, Zones: zones}}},
	} {
		if _, err := New(Config{Policy: policy}); !errors.Is(err, ErrConfig) {
			t.Error(name, err)
		}
	}
	h, err := New(Config{Policy: Policy{Keys: []tsig.Key{{Name: testKey, Secret: short, AllowShort: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	before := h.policy.Load()
	if err = h.SetPolicy(Policy{Peers: []Peer{{}}}); err == nil || h.policy.Load() != before {
		t.Fatal("invalid policy replaced the active one")
	}
	if _, err = New(Config{Store: NewStore(StoreOptions{}), Current: func(string) *View { return nil }}); !errors.Is(err, ErrConfig) {
		t.Fatal("two image sources")
	}
}

func TestTransferStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, clock := testHandler(t, 150, time.Now())
		request, wire := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
		peer := netip.MustParseAddr("192.0.2.8")
		mac := request.IsTsig().MAC
		messages, records := 0, 0
		var previous uint64
		err := h.Stream(t.Context(), wire, peer, func(raw []byte) error {
			m := new(dns.Msg)
			if e := m.Unpack(raw); e != nil {
				return e
			}
			if e := dns.TsigVerify(raw, testSecret(), mac, messages != 0); e != nil {
				return e
			}
			if m.IsTsig().TimeSigned < previous {
				t.Error("TSIG clock went backwards")
			}
			previous = m.IsTsig().TimeSigned
			h.config.Clock = timeshim.NewFake(clock.Now().Add(-time.Second))
			mac = m.IsTsig().MAC
			messages++
			records += len(m.Answer)
			return nil
		})
		if err != nil || messages < 2 || records != 154 {
			t.Fatal(err, messages, records)
		}
		err = h.Stream(t.Context(), wire, peer, func([]byte) error { return context.Canceled })
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}

func TestKeyAlgorithms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, clock := testHandler(t, 1, time.Now())
		h.config.OnNotify = func(context.Context, Notice) error { return nil }
		policy := testPolicy()
		algorithms := []string{dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512}
		for _, algorithm := range algorithms {
			policy.Keys = append(policy.Keys, tsig.Key{Name: algorithm, Algorithm: algorithm, Secret: testSecret()})
			policy.Peers = append(policy.Peers, Peer{Prefix: policy.Peers[0].Prefix, KeyName: algorithm, Zones: policy.Peers[0].Zones})
		}
		if err := h.SetPolicy(policy); err != nil {
			t.Fatal(err)
		}
		// Each key accepts only its own algorithm.
		for _, key := range algorithms {
			for _, algorithm := range algorithms {
				m := new(dns.Msg).SetNotify("example.test.")
				m.SetTsig(key, algorithm, 300, clock.Now().Unix())
				raw, mac, err := dns.TsigGenerate(m, testSecret(), "", false)
				if err != nil {
					t.Fatal(err)
				}
				response, err := h.Packet(t.Context(), raw, testPeer())
				if err != nil {
					t.Fatal(err)
				}
				if key == algorithm {
					if err = dns.TsigVerify(response, testSecret(), mac, false); err != nil {
						t.Fatal(key, err)
					}
					continue
				}
				var denied dns.Msg
				if err = denied.Unpack(response); err != nil {
					t.Fatal(err)
				}
				if sig := denied.IsTsig(); sig == nil || sig.Error != dns.RcodeBadKey {
					t.Fatal("unexpected algorithm accepted")
				}
			}
		}
	})
}

func TestTransactionBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, clock := testHandler(t, 10, time.Now())
		peer := netip.MustParseAddr("192.0.2.5")
		for _, code := range []int{0, -1, dns.RcodeBadKey, dns.RcodeBadSig, dns.RcodeBadTime} {
			m := new(dns.Msg).SetNotify("example.test.").SetEdns0(1232, false)
			key := "transfer.example."
			stamp := clock.Now().Unix()
			if code == dns.RcodeBadKey {
				key = "missing.example."
			}
			if code == -1 {
				m.IsEdns0().SetVersion(1)
			}
			if code == dns.RcodeBadTime {
				stamp -= 600
			}
			m.SetTsig(key, dns.HmacSHA256, 300, stamp)
			raw, requestMAC, err := dns.TsigGenerate(m, testSecret(), "", false)
			if err != nil {
				t.Fatal(err)
			}
			if code == dns.RcodeBadSig {
				raw[len(raw)-9] ^= 1
			}
			h.config.OnNotify = func(context.Context, Notice) error { return nil }
			b, err := h.Packet(t.Context(), raw, peer)
			var reply dns.Msg
			if err != nil || reply.Unpack(b) != nil || reply.IsEdns0() == nil || reply.IsTsig() == nil {
				t.Error(code, err)
				continue
			}
			sig := reply.IsTsig()
			if code == 0 || code == -1 {
				if code == -1 {
					code = dns.RcodeBadVers
				}
				if reply.Rcode != code || sig.MAC == "" {
					t.Error(code, &reply)
				}
			} else if reply.Rcode != dns.RcodeNotAuth || int(sig.Error) != code || (sig.MAC != "") != (code == dns.RcodeBadTime) || code == dns.RcodeBadTime && (sig.OtherLen != 6 || sig.TimeSigned != uint64(stamp) || !validErrorMAC(t, b, sig, requestMAC)) {
				t.Error(code, &reply)
			}
		}
		q, _ := signedRequest(t, dns.TypeIXFR, 9, clock.Now())
		q.Ns[0].(*dns.SOA).Serial = 9
		q.Extra = append([]dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 512}}}, q.IsTsig())
		store := NewStore(StoreOptions{})
		records := testRecords(t, 10, 0)
		soa := records[0].(*dns.SOA)
		soa.Ns = strings.Repeat(strings.Repeat("x", 59)+".", 4)
		soa.Mbox = soa.Ns
		snap, e := NewSnapshot("example.test.", records)
		if e != nil {
			t.Fatal(e)
		}
		if e = store.Publish(snap); e != nil {
			t.Fatal(e)
		}
		h.config.Store = store
		raw, _, e := dns.TsigGenerate(q, testSecret(), "", false)
		if e != nil {
			t.Fatal(e)
		}
		b, e := h.Packet(t.Context(), raw, peer)
		var m dns.Msg
		if e != nil || len(b) > 512 || m.Unpack(b) != nil || !m.Truncated || len(m.Question) != 1 || len(m.Extra) != 1 || m.IsTsig() == nil {
			t.Error("udp budget", len(b), e)
		}
	})
}

func TestPaddedFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, clock := testHandler(t, 150, time.Now())
		q, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
		mac := q.IsTsig().MAC
		first := true
		err := h.StreamDoQ(t.Context(), raw, netip.MustParseAddr("192.0.2.5"), func(frame []byte) error {
			var m dns.Msg
			if m.Unpack(frame) != nil || m.IsEdns0() == nil || len(frame)%468 != 0 {
				t.Errorf("frame size %d", len(frame))
			}
			if e := dns.TsigVerify(frame, testSecret(), mac, !first); e != nil {
				return e
			}
			mac = m.IsTsig().MAC
			first = false
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestAuthenticatedShortMAC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, clock := testHandler(t, 2, time.Now())
		for _, n := range []int{15, 16, 31} {
			q, _ := signedRequest(t, dns.TypeIXFR, 9, clock.Now())
			sig := q.IsTsig()
			sig.MAC, sig.MACSize = sig.MAC[:2*n], uint16(n)
			raw, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			answer, err := h.Packet(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
			var m dns.Msg
			if err != nil || m.Unpack(answer) != nil {
				t.Fatal(err)
			}
			replySig := m.IsTsig()
			if n < 16 {
				if m.Rcode != dns.RcodeFormatError || replySig != nil {
					t.Error(&m)
				}
				continue
			}
			if m.Rcode != dns.RcodeNotAuth || replySig == nil || replySig.Error != dns.RcodeBadTrunc || !validErrorMAC(t, answer, replySig, sig.MAC) {
				t.Error(&m)
			}
		}
	})
}

// The DNS decoder returns ErrAuth on NOTAUTH before verifying its MAC.
// Assemble the response input independently, including the TSIG error fields.
func validErrorMAC(t *testing.T, raw []byte, sig *dns.TSIG, requestMAC string) bool {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(testSecret())
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	writeHex := func(s string) {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		mac.Write(binary.BigEndian.AppendUint16(nil, uint16(len(b))))
		mac.Write(b)
	}
	writeName := func(name string) {
		var b [255]byte
		n, e := dns.PackDomainName(dns.CanonicalName(name), b[:], 0, nil, false)
		if e != nil {
			t.Fatal(e)
		}
		mac.Write(b[:n])
	}
	writeHex(requestMAC)
	body := slices.Clone(raw[:len(raw)-dns.Len(sig)])
	binary.BigEndian.PutUint16(body[10:], binary.BigEndian.Uint16(body[10:])-1)
	mac.Write(body)
	writeName(sig.Hdr.Name)
	mac.Write([]byte{0, 255, 0, 0, 0, 0})
	writeName(sig.Algorithm)
	mac.Write(binary.BigEndian.AppendUint64(nil, sig.TimeSigned)[2:])
	mac.Write(binary.BigEndian.AppendUint16(nil, sig.Fudge))
	mac.Write(binary.BigEndian.AppendUint16(nil, sig.Error))
	writeHex(sig.OtherData)
	return strings.EqualFold(sig.MAC, hex.EncodeToString(mac.Sum(nil)))
}

func TestUDPAXFRRefusal(t *testing.T) {
	h, clock := testHandler(t, 2, time.Unix(1700000000, 0))
	_, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	reply, err := h.Packet(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
	var m dns.Msg
	if err != nil || m.Unpack(reply) != nil {
		t.Fatal(err)
	}
	if sig := m.IsTsig(); m.Rcode != dns.RcodeRefused || sig == nil || sig.MAC == "" {
		t.Fatal(&m)
	}
}

func TestIXFRFrameCost(t *testing.T) {
	h, clock := testHandler(t, 4, time.Unix(1700000000, 0))
	if err := h.config.Store.Publish(testSnapshot(t, 11, 4)); err != nil {
		t.Fatal(err)
	}
	h.config.Limits.MessageBytes = 250
	_, raw := signedRequest(t, dns.TypeIXFR, 10, clock.Now())
	for _, tc := range []struct {
		name          string
		records       int
		budget        int64
		frames, bytes int
		pad           bool
	}{
		{"only IXFR fits record limit", 4, 766, 4, 766, false},
		{"both fit", 8, 766, 3, 701, false},
		{"only AXFR fits byte limit", 8, 701, 3, 701, false},
		{"neither fits", 8, 700, 1, 0, false},
		{"padded IXFR", 8, 4 * paddingBlock, 4, 4 * paddingBlock, true},
		{"padding exceeds limit", 8, 4*paddingBlock - 1, 1, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.config.Limits.Records, h.config.Limits.Bytes = tc.records, tc.budget
			stream := h.Stream
			if tc.pad {
				stream = h.StreamDoQ
			}
			var frames, size int
			err := stream(t.Context(), raw, testPeer(), func(packet []byte) error {
				frames++
				var m dns.Msg
				if e := m.Unpack(packet); e != nil {
					return e
				}
				if tc.bytes == 0 {
					if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
						t.Fatal("partial transfer", &m)
					}
				} else {
					if m.Rcode != 0 || len(m.Answer) == 0 {
						t.Fatal(&m)
					}
					size += len(packet)
				}
				return nil
			})
			if err != nil || frames != tc.frames || size != tc.bytes {
				t.Fatal(frames, size, err)
			}
		})
	}
}

func TestTransferEscapedRecordBudget(t *testing.T) {
	h, clock := testHandler(t, 0, time.Unix(1700000000, 0))
	records := testRecords(t, 11, 0)
	rr := &dns.TXT{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat(`\097`, 50)}}
	snap, err := NewSnapshot("example.test.", append(records, rr))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.config.Store.Publish(snap); err != nil {
		t.Fatal(err)
	}
	_, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	// The presentation of the TXT is 150 bytes longer than its wire data.
	h.config.Limits.Bytes = paddingBlock
	h.config.Limits.MessageBytes = paddingBlock
	frames := 0
	err = h.StreamDoQ(t.Context(), raw, testPeer(), func(b []byte) error {
		frames++
		var m dns.Msg
		if e := m.Unpack(b); e != nil || m.Rcode != 0 || len(b) != paddingBlock || len(m.Answer) != 5 {
			t.Fatal(e, len(b), &m)
		}
		return nil
	})
	if err != nil || frames != 1 {
		t.Fatal(frames, err)
	}
}
