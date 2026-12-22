package authdns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/miekg/dns"
)

func TestOverlappingReply(t *testing.T) {
	s, _, _ := fixtureServer(t, false)
	q := question("WwW.Example.Test.", dns.TypeA, false)
	q.Id = 1234
	q.CheckingDisabled = true
	raw, _ := q.Pack()
	want, err := s.AppendReply(t.Context(), nil, raw, Client{})
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{0, 3, -4, 100} {
		b := make([]byte, 512)
		copy(b[8:], raw)
		got, e := s.AppendReply(t.Context(), b[8+off:8+off], b[8:8+len(raw)], Client{})
		if e != nil || !bytes.Equal(want, got) {
			t.Errorf("offset %d: %x", off, got)
		}
	}
}

func TestQueryBoundaries(t *testing.T) {
	s, _, _ := fixtureServer(t, true)
	r := s.Answer(t.Context(), question("example.test.", dns.TypeDS, true), Client{})
	if !r.Authoritative || r.Rcode != 0 || len(r.Answer) != 0 || len(r.Ns) < 4 {
		t.Errorf("child DS: %s", r)
	}
	r = s.Answer(t.Context(), question("example.test.", dns.TypeNS, true), Client{})
	if len(r.Extra) != 3 {
		t.Errorf("additional: %s", r)
	}
	s.capture = func(context.Context, Query) (any, error) { return nil, ErrUnavailable }
	if s.Answer(t.Context(), question("www.example.test.", dns.TypeA, false), Client{}).Rcode != 0 {
		t.Error("static lookup captured state")
	}
	for _, rr := range []string{"@ 60 IN MX 1 alias.example.test.", "sub 60 IN NS missing.example.test."} {
		if _, err := Compile(ZoneConfig{Origin: "example.test.", Records: append(fixtureRecords(t), recordsFor(t, rr)...)}); err == nil {
			t.Error(rr)
		}
	}
	for _, kind := range []uint16{0, 253, 254, 65535} {
		input := append(fixtureRecords(t), &dns.RFC3597{Hdr: dns.RR_Header{Name: "example.test.", Class: 1, Rrtype: kind}, Rdata: "ab"})
		if _, err := Compile(ZoneConfig{Origin: "example.test.", Records: input}); err == nil {
			t.Error(kind)
		}
		if _, err := transfer.NewSnapshot("example.test.", input); err == nil {
			t.Error("snapshot", kind)
		}
	}
}

func TestAliasRelocation(t *testing.T) {
	s, _, _ := fixtureServer(t, false)
	records, err := ParseZone(strings.NewReader("example.net. 1 IN SOA ns.example.org. host.example.org. 1 2 3 4 5\nexample.net. 1 IN NS ns.example.org.\nother.example.net. 1 IN A 192.0.2.5"), "example.net.", ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	z, err := Compile(ZoneConfig{Origin: "example.net.", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(z); err != nil {
		t.Fatal(err)
	}
	if r := s.Answer(t.Context(), question("outside.example.test.", dns.TypeA, false), Client{}); len(r.Answer) != 2 {
		t.Error(r)
	}
	if name, ok := dnameTarget(`a\.b.x.redirect.example.test.`, &dns.DNAME{Hdr: dns.RR_Header{Name: "redirect.example.test."}, Target: "."}); !ok || name != `a\.b.x.` {
		t.Error(name)
	}
}

func TestCookieOnlyAndWireSubnet(t *testing.T) {
	s, _, _ := fixtureServer(t, false)
	s.cookies = new(CookieJar)
	s.cookies.Rotate([16]byte{})
	s.SetRRL(RRL{Responses: 10})
	client := Client{Address: netip.MustParseAddr("192.0.2.1")}
	q := new(dns.Msg)
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"}}
	raw, _ := q.Pack()
	b, e := s.AppendReply(t.Context(), nil, raw, client)
	var reply dns.Msg
	if e != nil || reply.Unpack(b) != nil {
		t.Fatal(e)
	}
	if opt := reply.IsEdns0(); reply.Rcode != 0 || opt == nil || len(opt.Option) != 1 {
		t.Error(e, reply.String())
	}
	for _, n := range []int{2, 4} {
		q = question("www.example.test.", dns.TypeA, true)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0SUBNET, Data: append([]byte{0, 1, 24, 0}, make([]byte, n)...)}}
		raw, _ = q.Pack()
		b, e = s.AppendReply(t.Context(), nil, raw, client)
		if e != nil || reply.Unpack(b) != nil || reply.Rcode != dns.RcodeFormatError {
			t.Error(n, e, binary.BigEndian.Uint16(raw))
		}
	}
}

func TestDynamicWireBudget(t *testing.T) {
	for _, size := range []int{4, 255, 256, 65536} {
		rr := recordsFor(t, "txt 60 IN TXT hello")[0].(*dns.TXT)
		rr.Txt = []string{strings.Repeat("x", size)}
		count := 257
		if size == 255 {
			count = 256
		}
		if size > 255 {
			count = 1
		}
		set := make([]dns.RR, count)
		for i := range set {
			set[i] = rr
		}
		z, err := Compile(ZoneConfig{Origin: "example.test.", Records: fixtureRecords(t), Dynamic: []DynamicRRSet{{Name: "txt", Type: dns.TypeTXT, Resolver: ResolverFunc(func(context.Context, Query) (DynamicAnswer, error) { return DynamicAnswer{Records: set}, nil })}}})
		if err != nil {
			t.Fatal(err)
		}
		s := New(Config{})
		if err = s.Publish(z); err != nil {
			t.Fatal(err)
		}
		r := s.Answer(t.Context(), question("txt.example.test.", dns.TypeTXT, size <= 255), Client{})
		if size == 4 && len(r.Answer) != count || size >= 255 && r.Rcode != dns.RcodeServerFailure {
			t.Error(size, r.Rcode, len(r.Answer))
		}
	}
}

func TestTransportPadding(t *testing.T) {
	s, _, _ := fixtureServer(t, false)
	q := question("www.example.test.", dns.TypeA, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{}}
	for _, tr := range []Transport{UDP, TCP, DoT, DoH, DoQ, 99} {
		r := s.Answer(t.Context(), q, Client{Transport: tr})
		if tr > DoQ && r.Rcode != dns.RcodeFormatError || tr <= DoQ && (r.Len()%468 == 0) != (tr >= DoT) {
			t.Error(tr, r.Len(), r.Rcode)
		}
	}
}

func TestUpdateWKS(t *testing.T) {
	h := dns.RR_Header{Name: "x.example.test.", Class: 1, Rrtype: 11}
	a := &dns.RFC3597{Hdr: h, Rdata: "c00002010680"}
	b := &dns.RFC3597{Hdr: h, Rdata: "c00002010640"}
	records, changed := applyEdits([]dns.RR{a}, "example.test.", []dns.RR{b})
	if !changed || len(records) != 1 || !dns.IsDuplicate(records[0], b) {
		t.Error(records)
	}
	// A zone may hold several records with one address and protocol. An
	// addition replaces all of them, and a deletion finds each by its value.
	c := &dns.RFC3597{Hdr: h, Rdata: "c00002010620"}
	records, changed = applyEdits([]dns.RR{a, b}, "example.test.", []dns.RR{c})
	if !changed || len(records) != 1 || !dns.IsDuplicate(records[0], c) {
		t.Error(records)
	}
	gone := dns.Copy(a)
	gone.Header().Class = dns.ClassNONE
	records, changed = applyEdits([]dns.RR{a, b}, "example.test.", []dns.RR{gone})
	if !changed || len(records) != 1 || !dns.IsDuplicate(records[0], b) {
		t.Error(records)
	}
	records, changed = applyEdits([]dns.RR{a, b}, "example.test.", []dns.RR{c, a, b})
	if !changed || len(records) != 1 || !dns.IsDuplicate(records[0], b) {
		t.Error(records)
	}
}

func TestUpdateWithoutNetEffect(t *testing.T) {
	origin := "example.test."
	records := fixtureRecords(t)
	host := recordsFor(t, "www 60 IN A 192.0.2.2")[0]
	fresh := recordsFor(t, "fresh 60 IN A 192.0.2.9")[0]
	other := dns.Copy(host)
	other.Header().Ttl = 61
	remove := func(rr dns.RR, class, kind uint16) dns.RR {
		gone := dns.Copy(rr)
		gone.Header().Class, gone.Header().Ttl = class, 0
		if class == dns.ClassANY {
			return &dns.ANY{Hdr: dns.RR_Header{Name: rr.Header().Name, Class: dns.ClassANY, Rrtype: kind}}
		}
		return gone
	}
	for name, tc := range map[string]struct {
		ops     []dns.RR
		changed bool
	}{
		"existing record":   {[]dns.RR{host}, false},
		"replaced by equal": {[]dns.RR{remove(host, dns.ClassANY, dns.TypeA), host}, false},
		"added and removed": {[]dns.RR{fresh, remove(fresh, dns.ClassNONE, dns.TypeA)}, false},
		"TTL and back":      {[]dns.RR{other, host}, false},
		"other TTL":         {[]dns.RR{other}, true},
		"removed":           {[]dns.RR{remove(host, dns.ClassNONE, dns.TypeA)}, true},
	} {
		edited, changed := applyEdits(records, origin, tc.ops)
		if changed != tc.changed || !changed && !sameRecords(edited, records) {
			t.Error(name, changed, edited)
		}
	}
}

type memoryEntries struct{ entries []Entry }

func (m *memoryEntries) Read(_ context.Context, after uint64) ([]Entry, error) {
	return m.entries[after:], nil
}
func (m *memoryEntries) Append(_ context.Context, e Entry) error {
	m.entries = append(m.entries, e)
	return nil
}

func TestNotificationCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, err := Open(t.Context(), Config{}, DatabaseOptions{Store: new(memoryEntries)})
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		block := make(chan struct{})
		peer := netip.MustParseAddrPort("192.0.2.53:53")
		f, err := transfer.NewFetcher(transfer.FetchOptions{Keys: []tsig.Key{{Name: "key.", Secret: base64.StdEncoding.EncodeToString(make([]byte, 32))}}, Dial: func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			<-block
			return nil, ErrUnavailable
		}})
		if err != nil {
			t.Fatal(err)
		}
		r := Secondary{Server: s, Fetcher: f, Origin: "example.test.", Primary: transfer.Target{Address: peer, KeyName: "key."}}
		n := transfer.Notice{Origin: r.Origin, Peer: peer.Addr()}
		if err = r.Notify(t.Context(), n); !errors.Is(err, ErrUnavailable) {
			t.Fatal("acknowledged without a service", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		running := make(chan error, 1)
		go func() { running <- r.Run(ctx, time.Hour, nil) }()
		synctest.Wait()
		// The notification does not depend on the life of its request.
		for range 2 {
			request, end := context.WithCancel(t.Context())
			if err = r.Notify(request, n); err != nil {
				t.Error(err)
			}
			end()
		}
		joined := make(chan error, 1)
		go func() { _, e := r.Refresh(t.Context()); joined <- e }()
		synctest.Wait()
		if len(joined) != 0 || calls.Load() != 1 {
			t.Error("calls", calls.Load())
		}
		close(block)
		if e := <-joined; !errors.Is(e, ErrUnavailable) {
			t.Error(e)
		}
		synctest.Wait()
		// One transfer follows a notification that came during another one.
		if calls.Load() != 2 {
			t.Error("calls", calls.Load())
		}
		if err = r.Notify(t.Context(), n); err != nil {
			t.Error(err)
		}
		if err = r.WaitRefresh(t.Context()); !errors.Is(err, ErrUnavailable) || calls.Load() != 3 {
			t.Error("calls", calls.Load(), err)
		}
		cancel()
		if err = <-running; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
}

func TestFetchConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		f, err := transfer.NewFetcher(transfer.FetchOptions{Limits: transfer.FetchLimits{Concurrent: 1}, Keys: []tsig.Key{{Name: "key.", Secret: base64.StdEncoding.EncodeToString(make([]byte, 32))}}, Dial: func(context.Context, string, string) (net.Conn, error) { <-block; return nil, ErrUnavailable }})
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 2)
		for range 2 {
			go func() {
				_, e := f.FetchAXFR(t.Context(), "example.test.", transfer.Target{Address: netip.MustParseAddrPort("192.0.2.53:53"), KeyName: "key."})
				result <- e
			}()
		}
		synctest.Wait()
		if len(result) != 1 {
			t.Error("second fetch entered dial")
		}
		close(block)
		if !errors.Is(<-result, transfer.ErrLimit) {
			t.Error("missing limit error")
		}
		if e := <-result; !errors.Is(e, ErrUnavailable) {
			t.Error(e)
		}
	})
}

func TestConfigCategories(t *testing.T) {
	_, storeErr := Open(t.Context(), Config{}, DatabaseOptions{})
	_, updateErr := NewUpdateHandler(UpdateConfig{})
	for _, err := range []error{transfer.ErrConfig, dnssec.ErrConfig, storeErr, updateErr} {
		if !errors.Is(err, ErrConfig) {
			t.Error(err)
		}
	}
}

func TestAdditionalData(t *testing.T) {
	s, source, _ := fixtureServer(t, true)
	records := append(fixtureRecords(t), recordsFor(t, `
@ 60 IN MX 1 www.example.test.
www 60 IN HTTPS 1 . alpn=h2
svc 60 IN SVCB 0 WwW.example.test.
sibling 60 IN NS ns.child.example.test.
`)...)
	z, err := Compile(ZoneConfig{Origin: source.origin, Signer: source.signer, Records: records})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Publish(z); err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		name string
		kind uint16
		n    int
	}{
		{z.origin, dns.TypeMX, 5}, {"www.example.test.", dns.TypeHTTPS, 5}, {"svc.example.test.", dns.TypeSVCB, 5}, {"mail.example.test.", dns.TypeMX, 1}, {"sibling.example.test.", dns.TypeNS, 2},
	} {
		m := s.Answer(t.Context(), question(v.name, v.kind, true), Client{})
		if len(m.Extra) != v.n {
			t.Error(m)
		}
		if !m.Authoritative {
			dropOptional(m)
			if len(m.Extra) != 1 {
				t.Error("sibling glue displaced required data")
			}
		}
	}
}

func TestUpdateTTLReplacement(t *testing.T) {
	records := fixtureRecords(t)
	first := records[len(records)-1].(*dns.MX)
	second := dns.Copy(first).(*dns.MX)
	second.Preference++
	set := []dns.RR{first, second}
	op := dns.Copy(first)
	op.Header().Ttl++
	got, changed := applyEdits(set, records[0].Header().Name, []dns.RR{op})
	if !changed || len(got) != 2 || got[0].Header().Ttl != op.Header().Ttl || got[1].Header().Ttl != op.Header().Ttl {
		t.Fatal("TTL replacement must cover the RRset", got)
	}
}

func TestRenewalReplay(t *testing.T) {
	_, z, clock := fixtureServer(t, true)
	signer := z.signer.(*dnssec.Signer)
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	log := new(memoryEntries)
	open := func() *Server {
		s, e := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: log, Policy: func(context.Context, string) (SigningPolicy, error) {
			return SigningPolicy{Signer: signer, Trust: trust, ZoneMD: []uint8{dns.ZoneMDHashAlgSHA384}}, nil
		}})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := open()
	cfg := ZoneConfig{Origin: z.origin, Records: fixtureRecords(t), MaxAliasHops: 42}
	cfg.Records[0].(*dns.SOA).Serial = ^uint32(0)
	if err = s.Commit(t.Context(), 0, "", cfg); err != nil {
		t.Fatal(err)
	}
	until := clock.Now().Add(time.Hour)
	if err = log.Append(t.Context(), Entry{Origin: z.origin, Revision: 2, Renew: true, ValidUntil: until, At: clock.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []*Server{s, open()} {
		if err = reader.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		input, rev, ok := reader.ZoneInput(z.origin)
		if !ok || rev != 2 || !input.ValidUntil.Equal(until) || input.MaxAliasHops != cfg.MaxAliasHops || len(input.Records) != len(cfg.Records) || reader.RefreshAt(z.origin).IsZero() {
			t.Error("lost publication metadata", rev, input.MaxAliasHops, len(input.Records), reader.RefreshAt(z.origin))
		}
	}
	if err = s.Resign(t.Context(), 2, "", z.origin); err != nil {
		t.Fatal(err)
	}
	if got := s.view.Load().zones[z.origin].Serial(); got != 1 {
		t.Error("automatic SOA wrap", got)
	}
}

func TestSignedTruncation(t *testing.T) {
	_, z, clock := fixtureServer(t, true)
	k, err := dnssec.Generate(z.origin, dns.ED25519, 60)
	if err != nil {
		t.Fatal(err)
	}
	key := SIG0Key{Key: dns.KEY{DNSKEY: k.DNSKEY}, Private: k.Private}
	key.Key.Hdr.Rrtype = dns.TypeKEY
	q := new(dns.Msg).SetUpdate(z.origin)
	request, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply := new(dns.Msg).SetRcode(q, dns.RcodeRefused).SetEdns0(512, false)
	reply.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 400)}}
	raw, err := key.sign(request, reply, 512, clock.Now())
	var got dns.Msg
	if err != nil || got.Unpack(raw) != nil || !got.Truncated || got.Rcode != dns.RcodeSuccess || !slices.Equal(got.Question, q.Question) || len(got.Extra) != 1 || got.Extra[0].Header().Rrtype != dns.TypeSIG {
		t.Fatal(err, &got)
	}
}

func TestSignedLeaseExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, z, clock := fixtureServer(t, true)
		signer := z.signer.(*dnssec.Signer)
		trust, err := signer.DS(0)
		if err != nil {
			t.Fatal(err)
		}
		server, err := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: new(memoryEntries), Policy: func(context.Context, string) (SigningPolicy, error) {
			return SigningPolicy{Trust: trust, Signer: signer}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		// The primary was restored from a backup with an older serial.
		cfg := ZoneConfig{Origin: z.origin, Records: fixtureRecords(t), ValidUntil: clock.Now().Add(time.Minute)}
		cfg.Records[0].(*dns.SOA).Serial = z.soa.Serial + 5
		if err = server.Commit(t.Context(), 0, "", cfg); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Minute)
		if server.TransferView(z.origin) != nil {
			t.Fatal("expired lease")
		}
		image, err := z.ExportRecords()
		if err != nil {
			t.Fatal(err)
		}
		client, peer := net.Pipe()
		secrets := map[string]string{z.origin: base64.StdEncoding.EncodeToString(make([]byte, 32))}
		fetcher, err := transfer.NewFetcher(transfer.FetchOptions{Keys: []tsig.Key{{Name: z.origin, Secret: secrets[z.origin]}}, Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			defer func() {
				if e := peer.Close(); e != nil {
					t.Error(e)
				}
			}()
			conn := &dns.Conn{Conn: peer, TsigSecret: secrets}
			q, e := conn.ReadMsg()
			if e != nil {
				t.Error(e)
				return
			}
			if q.Question[0].Qtype != dns.TypeAXFR {
				t.Error("compared serials with an expired copy")
				return
			}
			reply := new(dns.Msg).SetReply(q)
			reply.Authoritative = true
			reply.Answer = append([]dns.RR{z.soa}, slices.DeleteFunc(image, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeSOA })...)
			reply.Answer = append(reply.Answer, z.soa)
			reply.SetTsig(z.origin, dns.HmacSHA256, 300, time.Now().Unix())
			raw, _, e := dns.TsigGenerate(reply, secrets[z.origin], q.IsTsig().MAC, false)
			if e == nil {
				_, e = conn.Write(raw)
			}
			if e != nil {
				t.Error(e)
			}
		}()
		r := Secondary{Server: server, Fetcher: fetcher, Origin: z.origin, Primary: transfer.Target{Address: netip.AddrPortFrom(netip.IPv6Loopback(), 53), KeyName: z.origin}}
		if _, err = r.Refresh(t.Context()); err != nil || server.TransferView(strings.ToUpper(z.origin)) == nil || server.view.Load().zones[z.origin].Serial() != z.soa.Serial {
			t.Fatal("renewal", err)
		}
		clock.Advance(24 * time.Hour)
		if server.TransferView(z.origin) != nil {
			t.Fatal("lease outlived signatures")
		}
	})
}
