package authdns

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/miekg/dns"
)

const memoryKey = "update.example."

func memoryKeys(fill byte) []tsig.Key {
	secret := make([]byte, 32)
	secret[0] = fill
	return []tsig.Key{{Name: memoryKey, Secret: base64.StdEncoding.EncodeToString(secret)}}
}

// memoryOwner is an application that keeps its own records and publishes them
// to a server created with New.
type memoryOwner struct {
	server  *Server
	mu      sync.Mutex
	records []dns.RR
}

func (o *memoryOwner) publish(records []dns.RR) error {
	zone, err := Compile(ZoneConfig{Origin: "example.test.", Records: records, Transfer: true})
	if err != nil {
		return err
	}
	if err = o.server.Publish(zone); err != nil {
		return err
	}
	o.records = records
	return nil
}

func (o *memoryOwner) commit(_ context.Context, request UpdateRequest) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := request.Check(o.records); err != nil {
		return err
	}
	records, changed, err := request.Apply(o.records)
	if err != nil || !changed {
		return err
	}
	return o.publish(records)
}

func signedUpdate(t *testing.T, key tsig.Key, edit func(*dns.Msg)) []byte {
	t.Helper()
	m := new(dns.Msg).SetUpdate("example.test.")
	edit(m)
	raw, _, err := dns.TsigGenerate(m.SetTsig(key.Name, dns.HmacSHA256, 300, time.Now().Unix()), key.Secret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func updateRcode(t *testing.T, h *UpdateHandler, raw []byte) int {
	t.Helper()
	reply, err := h.ServeUpdate(t.Context(), raw, Client{Address: netip.IPv6Loopback()})
	var m dns.Msg
	if err != nil || m.Unpack(reply) != nil {
		t.Fatal(err)
	}
	return m.Rcode
}

func loopbackPolicy(t *testing.T, keys []tsig.Key, rules ...UpdateRule) UpdatePolicy {
	t.Helper()
	for i := range rules {
		rules[i].Prefix, rules[i].KeyName, rules[i].Origin = netip.MustParsePrefix("::/0"), memoryKey, "example.test."
	}
	authorize, err := AuthorizeRules(rules...)
	if err != nil {
		t.Fatal(err)
	}
	return UpdatePolicy{Keys: keys, Authorize: authorize}
}

// A server without a store takes updates and serves AXFR and IXFR over real
// sockets while all credentials and rules are replaced.
func TestMemoryUpdatesAndTransfers(t *testing.T) {
	owner := &memoryOwner{server: New(Config{})}
	if err := owner.publish(fixtureRecords(t)); err != nil {
		t.Fatal(err)
	}
	keys := memoryKeys(1)
	prefix := netip.MustParsePrefix("127.0.0.1/32")
	authorize, err := AuthorizeRules(UpdateRule{Prefix: prefix, KeyName: memoryKey, Origin: "example.test."})
	if err != nil {
		t.Fatal(err)
	}
	updates, err := NewUpdateHandler(UpdateConfig{Policy: UpdatePolicy{Keys: keys, Authorize: authorize}, Commit: owner.commit})
	if err != nil {
		t.Fatal(err)
	}
	transferPolicy := transfer.Policy{Keys: keys, Peers: []transfer.Peer{{Prefix: prefix, KeyName: memoryKey, Zones: []string{"example.test."}}}}
	transfers, err := transfer.New(transfer.Config{Current: owner.server.TransferView, Policy: transferPolicy})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- owner.server.Serve(ctx, udp, tcp, NetworkOptions{Updates: updates, Transfers: transfers})
	}()
	stop := make(chan struct{})
	var background sync.WaitGroup
	background.Go(func() {
		// Equivalent policies must never disturb a request.
		for {
			select {
			case <-stop:
				return
			default:
			}
			if e := errors.Join(updates.SetPolicy(UpdatePolicy{Keys: keys, Authorize: authorize}), transfers.SetPolicy(transferPolicy)); e != nil {
				t.Error(e)
				return
			}
		}
	})
	shutdown := sync.OnceFunc(func() {
		cancel()
		if serveErr := <-done; !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	})
	t.Cleanup(shutdown)
	fetcher, err := transfer.NewFetcher(transfer.FetchOptions{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	address := tcp.Addr().String()
	target := transfer.Target{Address: netip.MustParseAddrPort(address), KeyName: memoryKey}
	image, err := fetcher.FetchAXFR(ctx, "example.test.", target)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		transport := []string{"udp", "tcp"}[i%2]
		m := new(dns.Msg).SetUpdate("example.test.")
		m.Insert([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "app.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(100+i))}})
		m.SetTsig(memoryKey, dns.HmacSHA256, 300, time.Now().Unix())
		client := dns.Client{Net: transport, TsigSecret: map[string]string{memoryKey: keys[0].Secret}}
		reply, _, exchangeErr := client.ExchangeContext(ctx, m, address)
		if exchangeErr != nil || reply.Rcode != dns.RcodeSuccess {
			t.Fatal(transport, exchangeErr, reply)
		}
		if image, err = fetcher.FetchIXFR(ctx, image, target); err != nil {
			t.Fatal(err)
		}
		if image.Serial() != uint32(i+2) {
			t.Fatal("serial", image.Serial())
		}
	}
	close(stop)
	background.Wait()
	if reply := owner.server.Answer(ctx, question("app.example.test.", dns.TypeA, false), Client{}); len(reply.Answer) != 8 {
		t.Fatal(reply)
	}
	if err = transfers.SetPolicy(transfer.Policy{}); err != nil {
		t.Fatal(err)
	}
	if _, err = fetcher.FetchAXFR(ctx, "example.test.", target); err == nil {
		t.Fatal("revoked key still transfers")
	}
	// A transfer counts once its handler ends, which can be after the peer has
	// the last message. Serve returns when all handlers have ended.
	shutdown()
	if stats := transfers.Stats(); stats.Completed != 9 || stats.Refused != 1 || stats.Failed != 0 {
		t.Fatalf("%+v", stats)
	}
}

func TestMemoryJournal(t *testing.T) {
	server, plain, clock := fixtureServer(t, false)
	if server.TransferView(plain.origin) != nil || !errors.Is(server.Notify(t.Context(), plain.origin, new(transfer.Notifier), transfer.Target{}), ErrUnavailable) {
		t.Fatal("offered a zone without Transfer")
	}
	compile := func(serial uint32, extra string) *Zone {
		t.Helper()
		records := append(fixtureRecords(t), recordsFor(t, extra)...)
		records[0].(*dns.SOA).Serial = serial
		zone, err := Compile(ZoneConfig{Origin: plain.origin, Records: records, Transfer: true})
		if err != nil {
			t.Fatal(err)
		}
		return zone
	}
	first := compile(5, "")
	if err := server.Publish(first); err != nil {
		t.Fatal(err)
	}
	view := server.TransferView(plain.origin)
	if view == nil {
		t.Fatal("zone is not offered")
	}
	generation := server.Generation()
	if err := server.Publish(compile(5, "new 60 IN A 192.0.2.1")); !errors.Is(err, transfer.ErrSerial) || server.Generation() != generation {
		t.Fatal("changed records without a newer serial", err)
	}
	if err := server.Replace(compile(5, "")); err != nil || server.TransferView(plain.origin) != view {
		t.Fatal("identical records changed the journal", err)
	}
	update := CatalogUpdate{Revision: 1, Zones: []*Zone{compile(6, "new 60 IN A 192.0.2.1")}}
	source := testSource(func(context.Context, uint64) (CatalogUpdate, error) { return update, nil })
	if err := server.Reload(t.Context(), source); err != nil || server.TransferView(plain.origin) == view {
		t.Fatal(err)
	}
	update = CatalogUpdate{Base: 1, Revision: 2, Remove: []string{plain.origin}}
	if err := server.Reload(t.Context(), source); err != nil || server.TransferView(plain.origin) != nil {
		t.Fatal(err)
	}
	// A removed origin starts a new serial history.
	if err := server.Publish(first); err != nil || server.TransferView(plain.origin) == nil {
		t.Fatal(err)
	}
	if err := server.Publish(plain); err != nil || server.TransferView(plain.origin) != nil {
		t.Fatal("still offered", err)
	}
	leased, err := Compile(ZoneConfig{Origin: plain.origin, Records: fixtureRecords(t), Transfer: true, ValidUntil: clock.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Publish(leased); err != nil || server.TransferView(plain.origin) == nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	if server.TransferView(plain.origin) != nil {
		t.Fatal("offered an expired lease")
	}
}

func TestUpdateRules(t *testing.T) {
	keys := memoryKeys(1)
	commits := 0
	h, err := NewUpdateHandler(UpdateConfig{Commit: func(context.Context, UpdateRequest) error { commits++; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	insert := func(name string) []byte {
		return signedUpdate(t, keys[0], func(m *dns.Msg) {
			m.Insert([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}})
		})
	}
	for _, tc := range []struct {
		name string
		rule UpdateRule
		want int
	}{
		{"app.example.test.", UpdateRule{Owner: "app.example.test."}, dns.RcodeSuccess},
		{"a.app.example.test.", UpdateRule{Owner: "app.example.test."}, dns.RcodeRefused},
		{"app.example.test.", UpdateRule{Owner: "app.example.test.", Below: true}, dns.RcodeSuccess},
		{"a.b.APP.example.test.", UpdateRule{Owner: "App.example.test.", Below: true}, dns.RcodeSuccess},
		{"notapp.example.test.", UpdateRule{Owner: "app.example.test.", Below: true}, dns.RcodeRefused},
		{"example.test.", UpdateRule{Owner: "app.example.test.", Below: true}, dns.RcodeRefused},
		{"any.example.test.", UpdateRule{}, dns.RcodeSuccess},
		{"any.example.test.", UpdateRule{Types: []uint16{dns.TypeTXT}}, dns.RcodeRefused},
		{"app.other.test.", UpdateRule{}, dns.RcodeNotZone},
	} {
		if err = h.SetPolicy(loopbackPolicy(t, keys, tc.rule)); err != nil {
			t.Fatal(err)
		}
		before := commits
		if got := updateRcode(t, h, insert(tc.name)); got != tc.want || (commits != before) != (got == dns.RcodeSuccess) {
			t.Errorf("%s with %+v: %s", tc.name, tc.rule, dns.RcodeToString[got])
		}
	}
	if err = h.SetPolicy(UpdatePolicy{Keys: keys}); err != nil {
		t.Fatal(err)
	}
	if got := updateRcode(t, h, insert("app.example.test.")); got != dns.RcodeRefused {
		t.Error("a policy without Authorize permits updates")
	}
	if _, err = AuthorizeRules(UpdateRule{Prefix: netip.MustParsePrefix("::/0"), KeyName: memoryKey, Origin: "example.test.", Owner: "other.test."}); !errors.Is(err, ErrConfig) {
		t.Error("owner outside the zone", err)
	}
}

// Authorization, commit and the reply use the policy the request began with.
func TestUpdatePolicyIsPinned(t *testing.T) {
	keys := memoryKeys(1)
	var h *UpdateHandler
	var failure error
	h, err := NewUpdateHandler(UpdateConfig{
		Policy: UpdatePolicy{Keys: keys, Authorize: func(context.Context, UpdateRequest) error {
			return h.SetPolicy(UpdatePolicy{Keys: memoryKeys(2)})
		}},
		Commit: func(_ context.Context, request UpdateRequest) error {
			if request.KeyName != memoryKey || request.Origin != "example.test." || request.Client.Address != netip.IPv6Loopback() {
				t.Error("request identity")
			}
			return failure
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	original := h.policy.Load()
	raw := signedUpdate(t, keys[0], func(m *dns.Msg) { m.RemoveName([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: "www.example.test."}}}) })
	var sent dns.Msg
	if err = sent.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	sig := sent.IsTsig()
	if sig == nil {
		t.Fatal("unsigned request")
	}
	reply, err := h.ServeUpdate(t.Context(), raw, Client{Address: netip.IPv6Loopback()})
	if err != nil {
		t.Fatal(err)
	}
	if err = dns.TsigVerify(reply, keys[0].Secret, sig.MAC, false); err != nil {
		t.Fatal("reply changed keys", err)
	}
	if got := updateRcode(t, h, raw); got != dns.RcodeNotAuth {
		t.Fatal("new request used the old key", got)
	}
	for want, commitErr := range map[int]error{
		dns.RcodeServerFailure: errors.New("storage"),
		dns.RcodeYXDomain:      errors.Join(errors.New("detail"), UpdateError(dns.RcodeYXDomain)),
		dns.RcodeSuccess:       nil,
	} {
		h.policy.Store(original)
		failure = commitErr
		if got := updateRcode(t, h, raw); got != want {
			t.Error(dns.RcodeToString[got], commitErr)
		}
	}
}

func TestUpdateApply(t *testing.T) {
	records := fixtureRecords(t)
	m := new(dns.Msg).SetUpdate("example.test.")
	m.NameNotUsed([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: "www.example.test."}}})
	m.RemoveName([]dns.RR{&dns.ANY{Hdr: dns.RR_Header{Name: "www.example.test."}}})
	request := UpdateRequest{Origin: "example.test.", Prerequisites: m.Answer, Changes: m.Ns}
	if err := request.Check(records); !errors.Is(err, UpdateError(dns.RcodeYXDomain)) {
		t.Fatal(err)
	}
	result, changed, err := request.Apply(records)
	if err != nil || !changed || len(result) != len(records)-2 || records[0].(*dns.SOA).Serial != 1 {
		t.Fatal(changed, len(result), err)
	}
	for _, rr := range result {
		if soa, ok := rr.(*dns.SOA); ok && soa.Serial != 2 {
			t.Fatal("serial", soa.Serial)
		}
	}
	if _, changed, err = request.Apply(result); err != nil || changed {
		t.Fatal("repeated removal", changed, err)
	}
}

func TestAllowUnsigned(t *testing.T) {
	_, zone, clock := fixtureServer(t, true)
	signer := zone.signer.(*dnssec.Signer)
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	policy := SigningPolicy{Signer: signer, Trust: trust}
	server, err := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: new(memoryEntries), Policy: func(context.Context, string) (SigningPolicy, error) { return policy, nil }})
	if err != nil {
		t.Fatal(err)
	}
	records := fixtureRecords(t)
	config := ZoneConfig{Origin: zone.origin, Records: records}
	if err = server.Commit(t.Context(), 0, "", config); err != nil {
		t.Fatal(err)
	}
	records[0].(*dns.SOA).Serial++
	policy = SigningPolicy{}
	if err = server.Commit(t.Context(), 1, "", config); !errors.Is(err, dnssec.ErrKey) {
		t.Fatal("lost the signatures without permission", err)
	}
	policy.AllowUnsigned = true
	if err = server.Commit(t.Context(), 1, "", config); err != nil {
		t.Fatal(err)
	}
	if reply := server.Answer(t.Context(), question("www.example.test.", dns.TypeA, true), Client{}); len(reply.Answer) != 1 {
		t.Fatal(reply)
	}
}

// updateRelay forwards requests to the server that owns the zone.
type updateRelay struct{ primary string }

func (r updateRelay) ServeUpdate(ctx context.Context, packet []byte, _ Client) ([]byte, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", r.primary)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	link := &dns.Conn{Conn: conn}
	if _, err = link.Write(packet); err == nil {
		packet, err = link.ReadMsgHeader(nil)
	}
	return packet, errors.Join(err, link.Close())
}

// The relay holds no key. Both the request and the signed reply pass through
// it unchanged, so the client verifies the primary end to end.
func TestForwardedUpdate(t *testing.T) {
	keys := memoryKeys(1)
	owner := &memoryOwner{server: New(Config{})}
	if err := owner.publish(fixtureRecords(t)); err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("127.0.0.1/32")
	authorize, err := AuthorizeRules(UpdateRule{Prefix: prefix, KeyName: memoryKey, Origin: "example.test.", Owner: "app.example.test."})
	if err != nil {
		t.Fatal(err)
	}
	updates, err := NewUpdateHandler(UpdateConfig{Policy: UpdatePolicy{Keys: keys, Authorize: authorize}, Commit: owner.commit})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })
	listen := func(server *Server, service UpdateService) string {
		tcp, listenErr := net.Listen("tcp4", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		udp, listenErr := net.ListenPacket("udp4", tcp.Addr().String())
		if listenErr != nil {
			t.Fatal(errors.Join(listenErr, tcp.Close()))
		}
		running.Go(func() {
			if serveErr := server.Serve(ctx, udp, tcp, NetworkOptions{Updates: service}); !errors.Is(serveErr, context.Canceled) {
				t.Error(serveErr)
			}
		})
		return tcp.Addr().String()
	}
	relay := listen(New(Config{}), updateRelay{primary: listen(owner.server, updates)})
	for i, tc := range []struct {
		transport, name string
		rcode           int
	}{
		{"udp", "app.example.test.", dns.RcodeSuccess},
		{"tcp", "app.example.test.", dns.RcodeSuccess},
		{"udp", "other.example.test.", dns.RcodeRefused},
	} {
		m := new(dns.Msg).SetUpdate("example.test.")
		m.Insert([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: tc.name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(100+i))}})
		m.SetTsig(memoryKey, dns.HmacSHA256, 300, time.Now().Unix())
		client := dns.Client{Net: tc.transport, TsigSecret: map[string]string{memoryKey: keys[0].Secret}}
		reply, _, exchangeErr := client.ExchangeContext(ctx, m, relay)
		if exchangeErr != nil || reply.Rcode != tc.rcode || reply.IsTsig() == nil {
			t.Fatal(tc, exchangeErr, reply)
		}
	}
	if reply := owner.server.Answer(ctx, question("app.example.test.", dns.TypeA, false), Client{}); len(reply.Answer) != 2 {
		t.Fatal(reply)
	}
}
