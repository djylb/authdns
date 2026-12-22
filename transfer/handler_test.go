package transfer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func testSecret() string {
	return base64.StdEncoding.EncodeToString([]byte("deterministic-test-key-32-bytes!!"))
}

type recordingWriter struct {
	remote     net.Addr
	status     error
	output     []*dns.Msg
	wire       [][]byte
	secret     string
	mac        string
	timersOnly bool
	closed     bool
	afterWrite func()
}

func newRecordingWriter() *recordingWriter {
	return &recordingWriter{remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.5:1234"))}
}

func (w *recordingWriter) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (w *recordingWriter) RemoteAddr() net.Addr { return w.remote }
func (w *recordingWriter) TsigStatus() error    { return w.status }
func (w *recordingWriter) Hijack()              {}

func (w *recordingWriter) Close() error {
	w.closed = true
	return nil
}

func (w *recordingWriter) TsigTimersOnly(value bool) { w.timersOnly = value }

func (w *recordingWriter) Write(raw []byte) (int, error) {
	w.wire = append(w.wire, append([]byte(nil), raw...))
	return len(raw), nil
}

func (w *recordingWriter) WriteMsg(message *dns.Msg) error {
	w.output = append(w.output, message.Copy())
	if w.secret != "" && message.IsTsig() != nil {
		raw, mac, err := dns.TsigGenerate(message.Copy(), w.secret, w.mac, w.timersOnly)
		if err != nil {
			return err
		}
		w.mac = mac
		w.wire = append(w.wire, raw)
	}
	if w.afterWrite != nil {
		w.afterWrite()
	}
	return nil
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

func testHandler(t *testing.T, count int, now time.Time) (*Handler, *dns.Server, *timeshim.Fake) {
	t.Helper()
	clock := timeshim.NewFake(now)
	store := testStore(t, StoreOptions{})
	if err := store.Publish(testSnapshot(t, 10, count)); err != nil {
		t.Fatal(err)
	}
	handler, err := New(Config{Enabled: true, Store: store, Clock: clock, Secrets: map[string]string{"transfer.example.": testSecret()}, Peers: []Peer{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), KeyName: "transfer.example.", Zones: []string{"example.test."}}}, Limits: Limits{MessageBytes: 2048}})
	if err != nil {
		t.Fatal(err)
	}
	server := new(dns.Server)
	if err = handler.Bind(t.Context(), server, nil); err != nil {
		t.Fatal(err)
	}
	return handler, server, clock
}

func TestBindAndAuthorization(t *testing.T) {
	handler, server, clock := testHandler(t, 2, time.Unix(1700000000, 0))
	request, _ := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	writer := newRecordingWriter()
	handler.ServeDNS(writer, request)
	if writer.output[0].Rcode != dns.RcodeRefused {
		t.Fatal("bare handler must refuse an unverified transport")
	}
	writer = newRecordingWriter()
	server.Handler.ServeDNS(writer, request)
	if len(writer.output) != 1 || writer.output[0].Rcode != dns.RcodeSuccess || len(writer.output[0].Answer) != 6 {
		t.Fatal("authorized AXFR")
	}
	writer = newRecordingWriter()
	writer.remote = net.TCPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.5:1234"))
	server.Handler.ServeDNS(writer, request)
	if writer.output[0].Rcode != dns.RcodeRefused {
		t.Fatal("unlisted peer accepted")
	}
	writer = newRecordingWriter()
	writer.status = dns.ErrSig
	server.Handler.ServeDNS(writer, request)
	if sig := writer.output[0].IsTsig(); writer.output[0].Rcode != dns.RcodeNotAuth || sig == nil || sig.Error != dns.RcodeBadSig {
		t.Fatal("failed authentication accepted")
	}
	if server.TsigSecret["transfer.example."] != testSecret() || server.TsigProvider == nil {
		t.Fatal("Bind did not install verifier")
	}
	secrets := handler.Secrets()
	delete(secrets, "transfer.example.")
	if len(handler.Secrets()) != 1 {
		t.Fatal("secret map escaped")
	}
}

func TestDisabledAndOrdinaryDispatch(t *testing.T) {
	handler, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	ordinary := 0
	server := new(dns.Server)
	if err = handler.Bind(t.Context(), server, dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) { ordinary++ })); err != nil {
		t.Fatal(err)
	}
	request, _ := signedRequest(t, dns.TypeAXFR, 0, time.Unix(1700000000, 0))
	writer := newRecordingWriter()
	server.Handler.ServeDNS(writer, request)
	if writer.output[0].Rcode != dns.RcodeRefused || handler.Stats().Refused != 1 {
		t.Fatal("zero config enabled a transfer")
	}
	request.SetQuestion("example.test.", dns.TypeA)
	server.Handler.ServeDNS(writer, request)
	if ordinary != 1 {
		t.Fatal("normal handler was not called")
	}
}

func TestUDPAndIXFR(t *testing.T) {
	_, server, clock := testHandler(t, 2, time.Unix(1700000000, 0))
	request, _ := signedRequest(t, dns.TypeIXFR, 9, clock.Now())
	writer := newRecordingWriter()
	writer.remote = net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.5:1234"))
	server.Handler.ServeDNS(writer, request)
	if len(writer.output) != 1 || len(writer.output[0].Answer) != 1 || writer.output[0].Answer[0].(*dns.SOA).Serial != 10 {
		t.Fatal("UDP IXFR must return current SOA")
	}
	request, _ = signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	writer.output = nil
	server.Handler.ServeDNS(writer, request)
	if writer.output[0].Rcode != dns.RcodeRefused {
		t.Fatal("UDP AXFR accepted")
	}
}

func TestTSIGStreamingInteroperability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler, server, clock := testHandler(t, 150, time.Now())
		request, _ := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
		writer := newRecordingWriter()
		writer.secret, writer.mac = testSecret(), request.IsTsig().MAC
		server.Handler.ServeDNS(writer, request)
		if len(writer.wire) < 2 || handler.Stats().Completed != 1 {
			t.Fatal("expected a complete multi-message transfer")
		}
		mac := request.IsTsig().MAC
		count := 0
		for i, raw := range writer.wire {
			if len(raw) > 2048 {
				t.Fatal("message bound exceeded")
			}
			if err := dns.TsigVerify(slices.Clone(raw), testSecret(), mac, i != 0); err != nil {
				t.Fatalf("message %d TSIG chain: %v", i, err)
			}
			var message dns.Msg
			if err := message.Unpack(raw); err != nil {
				t.Fatal(err)
			}
			if message.Rcode != dns.RcodeSuccess || !message.Authoritative {
				t.Fatal("transfer response header")
			}
			mac = message.IsTsig().MAC
			count += len(message.Answer)
		}
		if count != 154 {
			t.Fatalf("record count: %d", count)
		}
	})
}

func TestTransferTimeAndConcurrencyBudgets(t *testing.T) {
	handler, server, clock := testHandler(t, 150, time.Unix(1700000000, 0))
	request, _ := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	writer := newRecordingWriter()
	writer.afterWrite = func() { clock.Advance(30 * time.Second) }
	server.Handler.ServeDNS(writer, request)
	if len(writer.output) != 1 || !writer.closed || handler.Stats().Failed != 1 {
		t.Fatal("elapsed transfer limit was not enforced between chunks")
	}
	handler.slots <- struct{}{}
	handler.slots <- struct{}{}
	writer = newRecordingWriter()
	server.Handler.ServeDNS(writer, request)
	<-handler.slots
	<-handler.slots
	if writer.output[0].Rcode != dns.RcodeServerFailure {
		t.Fatal("concurrency budget waited instead of refusing")
	}
}

func TestNotifyPacketInteroperability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		handler, _, clock := testHandler(t, 1, time.Now())
		notices := 0
		handler.config.OnNotify = func(ctx context.Context, notice Notice) error {
			if ctx.Err() != nil || notice.Origin != "example.test." || notice.Peer.String() != "192.0.2.5" {
				return errors.New("unexpected notice")
			}
			notices++
			return nil
		}
		request, raw := signedRequest(t, dns.TypeSOA, 0, clock.Now())
		response, err := handler.NotifyPacket(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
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
		response, err = handler.IXFRPacket(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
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
	notifier, err := NewNotifier(NotifyOptions{Enabled: true, Clock: clock, Secrets: map[string]string{"transfer.example.": testSecret()}, Exchange: func(ctx context.Context, request *dns.Msg, endpoint string) (*dns.Msg, time.Duration, error) {
		exchanges++
		if ctx.Err() != nil || endpoint != "192.0.2.5:53" || request.IsTsig().TimeSigned != 1700000000 {
			return nil, 0, errors.New("incorrect notification")
		}
		response := new(dns.Msg)
		response.SetReply(request)
		response.SetTsig("transfer.example.", dns.HmacSHA256, 300, clock.Now().Unix())
		response.IsTsig().MAC = strings.Repeat("00", 32)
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

func TestKeyConfig(t *testing.T) {
	if _, err := New(Config{Secrets: map[string]string{"key.example.": base64.StdEncoding.EncodeToString([]byte("short"))}}); !errors.Is(err, ErrConfig) {
		t.Fatal("short key accepted")
	}
	if _, err := New(Config{Enabled: true}); !errors.Is(err, ErrConfig) {
		t.Fatal("enabled without authority")
	}
	if _, err := New(Config{Secrets: map[string]string{"key.example.": strings.Repeat("!", 50)}}); !errors.Is(err, ErrConfig) {
		t.Fatal("invalid key encoding")
	}
}

func TestTransferStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _, clock := testHandler(t, 150, time.Now())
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

func TestPinnedNotificationAlgorithms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, _, clock := testHandler(t, 1, time.Now())
		for _, alg := range []string{dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA384, dns.HmacSHA512} {
			cfg := base.config
			cfg.Algorithm = alg
			cfg.OnNotify = func(context.Context, Notice) error { return nil }
			h, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			m := new(dns.Msg).SetNotify("example.test.")
			m.SetTsig("transfer.example.", alg, 300, clock.Now().Unix())
			raw, mac, err := dns.TsigGenerate(m, testSecret(), "", false)
			if err != nil {
				t.Fatal(err)
			}
			peer := netip.MustParseAddr("192.0.2.5")
			bad, e := base.NotifyPacket(t.Context(), raw, peer)
			var denied dns.Msg
			if e != nil || denied.Unpack(bad) != nil {
				t.Fatal("unexpected algorithm reply:", e)
			}
			if sig := denied.IsTsig(); sig == nil || sig.Error != dns.RcodeBadKey {
				t.Fatal("unexpected algorithm accepted")
			}
			response, err := h.NotifyPacket(t.Context(), raw, peer)
			if err != nil {
				t.Fatal(err)
			}
			if err = dns.TsigVerify(response, testSecret(), mac, false); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestTransactionBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _, clock := testHandler(t, 10, time.Now())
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
			b, err := h.NotifyPacket(t.Context(), raw, peer)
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
		store := testStore(t, StoreOptions{})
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
		b, e := h.IXFRPacket(t.Context(), raw, peer)
		var m dns.Msg
		if e != nil || len(b) > 512 || m.Unpack(b) != nil || !m.Truncated || len(m.Question) != 1 || len(m.Extra) != 1 || m.IsTsig() == nil {
			t.Error("udp budget", len(b), e)
		}
	})
}

func TestPaddedFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _, clock := testHandler(t, 150, time.Now())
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
		h, _, clock := testHandler(t, 2, time.Now())
		for _, n := range []int{15, 16, 31} {
			q, _ := signedRequest(t, dns.TypeIXFR, 9, clock.Now())
			sig := q.IsTsig()
			sig.MAC, sig.MACSize = sig.MAC[:2*n], uint16(n)
			raw, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			answer, err := h.IXFRPacket(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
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
	h, _, clock := testHandler(t, 2, time.Unix(1700000000, 0))
	_, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	reply, err := h.IXFRPacket(t.Context(), raw, netip.MustParseAddr("192.0.2.5"))
	var m dns.Msg
	if err != nil || m.Unpack(reply) != nil {
		t.Fatal(err)
	}
	if sig := m.IsTsig(); m.Rcode != dns.RcodeRefused || sig == nil || sig.MAC == "" {
		t.Fatal(&m)
	}
}
