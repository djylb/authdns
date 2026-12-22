package boltstore

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
	"go.etcd.io/bbolt"
)

const origin = "example."
const keyName = "writer.example."

func database(t *testing.T, path string) *bbolt.DB {
	t.Helper()
	db, err := bbolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	return db
}

func connect(t *testing.T, db *bbolt.DB, bucket string, policy authdns.SigningPolicy) *authdns.Server {
	t.Helper()
	store, err := New(db, bucket)
	if err != nil {
		t.Fatal(err)
	}
	server, err := authdns.Open(t.Context(), authdns.Config{}, authdns.DatabaseOptions{Store: store, Policy: func(context.Context, string) (authdns.SigningPolicy, error) { return policy, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func seed(t *testing.T, s *authdns.Server) {
	t.Helper()
	records, err := authdns.ParseZone(strings.NewReader("@ 60 IN SOA ns.example. hostmaster.example. 1 30 5 3600 60\n@ 60 IN NS ns.example.\nns 60 IN A 192.0.2.1\n"), origin, authdns.ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Commit(t.Context(), 0, "initial", authdns.ZoneConfig{Records: records, Origin: origin}); err != nil {
		t.Fatal(err)
	}
}

func TestSignedReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zones")
	db := database(t, path)
	key, err := dnssec.Generate(origin, dns.ED25519, 60)
	if err != nil {
		t.Fatal(err)
	}
	signals, err := dnssec.ChildSignals([]dnssec.Key{key}, dns.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dnssec.New(dnssec.Config{Keys: []dnssec.Key{key}, Signals: signals})
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	policy := authdns.SigningPolicy{Signer: signer, Trust: anchors, Denial: dnssec.NSEC3, ZoneMD: []uint8{dns.ZoneMDHashAlgSHA384, dns.ZoneMDHashAlgSHA512}}
	writer := connect(t, db, "catalog", policy)
	seed(t, writer)
	if writer.RefreshAt(origin).IsZero() {
		t.Fatal("missing refresh deadline")
	}
	if err = writer.Resign(t.Context(), 1, "rotation", origin); err != nil {
		t.Fatal(err)
	}
	policy.Signer = nil
	other := connect(t, db, "other", policy)
	if other.Revision() != 0 {
		t.Fatal("views leaked")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db = database(t, path)
	reader := connect(t, db, "catalog", policy)
	q := new(dns.Msg).SetQuestion("ns.example.", dns.TypeA).SetEdns0(1232, true)
	if got := reader.Answer(t.Context(), q, authdns.Client{}); len(got.Answer) != 2 {
		t.Fatal(got)
	}
	signalsQuery := new(dns.Msg).SetQuestion(origin, dns.TypeCDS).SetEdns0(1232, true)
	if got := reader.Answer(t.Context(), signalsQuery, authdns.Client{}); len(got.Answer) != 2 {
		t.Fatal(got)
	}
	if err = reader.Resign(t.Context(), 2, "replica", origin); !errors.Is(err, dnssec.ErrKey) {
		t.Fatal(err)
	}
	if err = reader.Delete(t.Context(), 0, "admin", origin); !errors.Is(err, authdns.ErrRevision) {
		t.Fatal(err)
	}
	if err = reader.Delete(t.Context(), 2, "admin", origin); err != nil {
		t.Fatal(err)
	}
	if reader.TransferView(origin) != nil || connect(t, db, "catalog", policy).Revision() != 3 {
		t.Fatal("tombstone")
	}
}

func TestPrimaryAndSecondary(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "zones"))
	primary := connect(t, db, "primary", authdns.SigningPolicy{})
	seed(t, primary)
	stale := connect(t, db, "primary", authdns.SigningPolicy{})
	secondary := connect(t, db, "replica", authdns.SigningPolicy{})
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secrets := map[string]string{keyName: secret}
	prefix := netip.MustParsePrefix("127.0.0.1/32")
	keys := []tsig.Key{{Name: keyName, Secret: secret}}
	updates := updateHandler(t, primary, authdns.UpdatePolicy{Keys: keys}, authdns.UpdateRule{Prefix: prefix, KeyName: keyName, Origin: origin, Owner: "app.example.", Types: []uint16{dns.TypeA}})
	transfers := transfer.Policy{Keys: keys, Peers: []transfer.Peer{{Prefix: prefix, KeyName: keyName, Zones: []string{origin}}}}
	handler, err := transfer.New(transfer.Config{Current: primary.TransferView, Policy: transfers})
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
		done <- primary.Serve(ctx, udp, tcp, authdns.NetworkOptions{Updates: updates, Transfers: handler})
	}()
	t.Cleanup(func() {
		cancel()
		if serveErr := <-done; !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	})
	addr := netip.MustParseAddrPort(tcp.Addr().String())
	fetcher, err := transfer.NewFetcher(transfer.FetchOptions{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	replica := authdns.Secondary{Server: secondary, Origin: origin, Primary: transfer.Target{Address: addr, KeyName: keyName}, Fetcher: fetcher}
	if delay, e := replica.Refresh(ctx); e != nil || delay != 30*time.Second {
		t.Fatal(delay, e)
	}
	exchange := func(transport string, m *dns.Msg) int {
		m.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
		c := dns.Client{Net: transport, TsigSecret: secrets}
		response, _, e := c.ExchangeContext(ctx, m, addr.String())
		if e != nil || response.IsTsig() == nil {
			t.Error(e, response)
			return -1
		}
		return response.Rcode
	}
	rr := func() []dns.RR {
		return []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "app.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 10)}}
	}
	var group sync.WaitGroup
	codes := make([]int, 2)
	for i, transport := range []string{"udp", "tcp"} {
		group.Go(func() {
			m := new(dns.Msg).SetUpdate(origin)
			m.RRsetNotUsed(rr())
			m.Insert(rr())
			codes[i] = exchange(transport, m)
		})
	}
	group.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{dns.RcodeSuccess, dns.RcodeYXRrset}) || primary.Revision() != 2 {
		t.Fatal(codes, primary.Revision())
	}
	if err = stale.Delete(ctx, 1, "stale", origin); !errors.Is(err, authdns.ErrRevision) || stale.Revision() != 1 {
		t.Fatal(err)
	}
	if err = stale.Sync(ctx); err != nil || stale.Revision() != 2 {
		t.Fatal(err)
	}
	listener, err := transfer.New(transfer.Config{Current: secondary.TransferView, Policy: transfers, OnNotify: replica.Notify})
	if err != nil {
		t.Fatal(err)
	}
	notifier, err := transfer.NewNotifier(transfer.NotifyOptions{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	worker := make(chan error, 1)
	go func() { worker <- secondary.Serve(ctx, sock, nil, authdns.NetworkOptions{Transfers: listener}) }()
	t.Cleanup(func() {
		cancel()
		if serveErr := <-worker; !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	})
	following := make(chan error, 1)
	go func() { following <- replica.Run(ctx, time.Minute, nil) }()
	t.Cleanup(func() {
		cancel()
		if runErr := <-following; !errors.Is(runErr, context.Canceled) {
			t.Error(runErr)
		}
	})
	for errors.Is(replica.Notify(ctx, transfer.Notice{Origin: origin, Peer: addr.Addr()}), authdns.ErrUnavailable) {
		runtime.Gosched()
	}
	receiver := transfer.Target{Address: netip.MustParseAddrPort(sock.LocalAddr().String()), KeyName: keyName}
	if err = primary.Notify(ctx, origin, notifier, receiver); err != nil {
		t.Fatal(err)
	}
	if err = replica.WaitRefresh(ctx); err != nil || secondary.Revision() < 2 {
		t.Fatal(err, secondary.Revision())
	}
	query := new(dns.Msg).SetQuestion("app.example.", dns.TypeA)
	if reply := secondary.Answer(ctx, query, authdns.Client{}); len(reply.Answer) != 1 {
		t.Fatal(reply)
	}
	forbidden := new(dns.Msg).SetUpdate(origin)
	forbidden.RemoveName(rr())
	if got := exchange("tcp", forbidden); got != dns.RcodeRefused {
		t.Fatal(got)
	}
	remove := new(dns.Msg).SetUpdate(origin)
	remove.Used(rr())
	remove.Remove(rr())
	if got := exchange("udp", remove); got != 0 || primary.Revision() != 3 {
		t.Fatal(got)
	}
	if err = replica.WaitRefresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = replica.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if reply := secondary.Answer(ctx, query, authdns.Client{}); reply.Rcode != dns.RcodeNameError {
		t.Fatal(reply)
	}
}

func TestSigningSchedule(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "zones"))
	store, err := New(db, "primary")
	if err != nil {
		t.Fatal(err)
	}
	clock := timeshim.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	old, err := dnssec.Generate(origin, dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	next, err := dnssec.Generate(origin, dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	stable := dnssec.State{Keys: []dnssec.StateKey{{DNSKEY: old.DNSKEY, Target: true, Requested: true, Anchored: true, HeldFrom: clock.Now(), Cached: dnssec.CachedAll}}}
	state, err := stable.Change([]dnssec.Key{next})
	if err != nil {
		t.Fatal(err)
	}
	handles := map[string]crypto.Signer{old.DNSKEY.PublicKey: old.Private, next.DNSKEY.PublicKey: next.Private}
	policy := func(context.Context, string) (authdns.SigningPolicy, error) {
		var wait dnssec.Wait
		var advanceErr error
		state, wait, advanceErr = state.Advance(dnssec.Observation{Now: clock.Now(), Applied: state.Step}, dnssec.Timing{})
		if advanceErr != nil {
			return authdns.SigningPolicy{}, advanceErr
		}
		keys := state.SignerKeys(func(public dns.DNSKEY) crypto.Signer { return handles[public.PublicKey] })
		signer, e := dnssec.New(dnssec.Config{Clock: clock, Keys: keys, NextChange: wait.Until})
		if e != nil {
			return authdns.SigningPolicy{}, e
		}
		return authdns.SigningPolicy{Signer: signer, Trust: []*dns.DS{old.DNSKEY.ToDS(dns.SHA256)}}, nil
	}
	activate := clock.Now().Add(300 * time.Second)
	s, err := authdns.Open(t.Context(), authdns.Config{Clock: clock}, authdns.DatabaseOptions{Store: store, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	seed(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.RunSigner(ctx, origin) }()
	defer func() {
		cancel()
		if e := <-done; !errors.Is(e, context.Canceled) {
			t.Error(e)
		}
	}()
	if err = clock.WaitDeadline(ctx, activate); err != nil {
		t.Fatal(err)
	}
	clock.AdvanceTo(activate)
	if err = clock.WaitDeadline(ctx, clock.Now().Add(23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	query := new(dns.Msg).SetQuestion(origin, dns.TypeSOA).SetEdns0(1232, true)
	reply := s.Answer(ctx, query, authdns.Client{})
	if s.Revision() != 2 || len(reply.Answer) != 2 || reply.Answer[0].(*dns.SOA).Serial != 2 || reply.Answer[1].(*dns.RRSIG).KeyTag != next.DNSKEY.KeyTag() {
		t.Fatal(s.Revision(), reply)
	}
}

type disconnectedStore struct {
	authdns.ZoneStore
	disconnected bool
}

func (s *disconnectedStore) Read(ctx context.Context, after uint64) ([]authdns.Entry, error) {
	if s.disconnected {
		return nil, authdns.ErrUnavailable
	}
	return s.ZoneStore.Read(ctx, after)
}

func TestPartitionLeaseAndRecovery(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	db := database(t, filepath.Join(t.TempDir(), "partition"))
	store, err := New(db, "shared")
	if err != nil {
		t.Fatal(err)
	}
	reader := &disconnectedStore{ZoneStore: store}
	primary, err := authdns.Open(t.Context(), authdns.Config{Clock: clock}, authdns.DatabaseOptions{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	replica, err := authdns.Open(t.Context(), authdns.Config{Clock: clock}, authdns.DatabaseOptions{Store: reader})
	if err != nil {
		t.Fatal(err)
	}
	records, err := authdns.ParseZone(strings.NewReader("@ 60 IN SOA ns.example. hostmaster.example. 1 30 5 3600 60\n@ 60 IN NS ns.example.\nns 60 IN A 192.0.2.1\n"), origin, authdns.ImportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	publish := func(serial uint32) {
		records[0].(*dns.SOA).Serial = serial
		if e := primary.Commit(t.Context(), primary.Revision(), "writer", authdns.ZoneConfig{Origin: origin, Records: records, ValidUntil: clock.Now().Add(time.Minute)}); e != nil {
			t.Fatal(e)
		}
	}
	publish(1)
	if err = replica.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	previous := replica.TransferView(origin)
	reader.disconnected = true
	clock.Advance(30 * time.Second)
	publish(2)
	if err = replica.Sync(t.Context()); !errors.Is(err, authdns.ErrUnavailable) {
		t.Fatal(err)
	}
	if !replica.Ready(1, 0, origin) || replica.Ready(2, 0, origin) || replica.TransferView(origin) != previous {
		t.Fatal("partition overwrote a live image")
	}
	q := new(dns.Msg).SetQuestion(origin, dns.TypeSOA)
	if got := replica.Answer(t.Context(), q, authdns.Client{}); got.Answer[0].(*dns.SOA).Serial != 1 || got.Answer[0].Header().Ttl != 30 {
		t.Fatal(got)
	}
	clock.Advance(30 * time.Second)
	if replica.Ready(1, 0, origin) || replica.TransferView(origin) != nil || replica.Answer(t.Context(), q, authdns.Client{}).Rcode != dns.RcodeServerFailure {
		t.Fatal("expired image remained visible")
	}
	reader.disconnected = false
	if err = replica.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !replica.Ready(2, 0, origin) || replica.TransferView(origin) == nil || replica.Answer(t.Context(), q, authdns.Client{}).Answer[0].(*dns.SOA).Serial != 2 {
		t.Fatal("failed to recover")
	}
}

func TestDigestPublication(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "digest"))
	policy := authdns.SigningPolicy{ZoneMD: []uint8{dns.ZoneMDHashAlgSHA384}}
	s := connect(t, db, "public", policy)
	seed(t, s)
	z, v, ok := s.ZoneInput(origin)
	published := func() []dns.RR {
		r := s.Answer(t.Context(), new(dns.Msg).SetQuestion(origin, dns.TypeZONEMD), authdns.Client{})
		return append(z.Records, r.Answer...)
	}
	if !ok || len(z.Records) != 3 || authdns.VerifyZoneDigest(origin, published()) != nil {
		t.Fatal("initial digest")
	}
	conflicting := z
	conflicting.Records = published()
	if err := s.Commit(t.Context(), v, "writer", conflicting); err == nil {
		t.Fatal("accepted conflicting ownership")
	}
	for _, rr := range z.Records {
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			soa.Serial++
		}
	}
	if authdns.VerifyZoneDigest(origin, published()) == nil {
		t.Fatal("old digest valid after edit")
	}
	if err := s.Commit(t.Context(), v, "writer", z); err != nil {
		t.Fatal(err)
	}
	z, _, _ = s.ZoneInput(origin)
	if err := authdns.VerifyZoneDigest(origin, published()); err != nil {
		t.Fatal(err)
	}
	store, err := New(db, "public")
	if err != nil {
		t.Fatal(err)
	}
	policy.ZoneMD = []uint8{dns.ZoneMDHashAlgSHA512}
	if _, err = authdns.Open(t.Context(), authdns.Config{}, authdns.DatabaseOptions{Store: store, Policy: func(context.Context, string) (authdns.SigningPolicy, error) { return policy, nil }}); !errors.Is(err, authdns.ErrZone) {
		t.Fatal(err)
	}
}

func TestExpiredColdStart(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "recovery"))
	store, err := New(db, "primary")
	if err != nil {
		t.Fatal(err)
	}
	clock := timeshim.NewFake(time.Unix(1800000000, 0))
	key, err := dnssec.Generate(origin, dns.ED25519, 60)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := dnssec.New(dnssec.Config{Keys: []dnssec.Key{key}, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := signer.DS(0)
	if err != nil {
		t.Fatal(err)
	}
	p := authdns.SigningPolicy{Signer: signer, Trust: trust}
	open := func() *authdns.Server {
		s, e := authdns.Open(t.Context(), authdns.Config{Clock: clock}, authdns.DatabaseOptions{Store: store, Policy: func(_ context.Context, name string) (authdns.SigningPolicy, error) {
			if name == origin {
				return p, nil
			}
			return authdns.SigningPolicy{}, nil
		}})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := open()
	seed(t, s)
	other, e := authdns.ParseZone(strings.NewReader("@ 1 IN SOA ns.example. admin.example. 1 2 3 4 5\n@ 1 IN NS ns.example."), "other.", authdns.ImportLimits{})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Commit(t.Context(), 1, "write", authdns.ZoneConfig{Origin: "other.", Records: other}); e != nil {
		t.Fatal(e)
	}
	clock.Advance(25 * time.Hour)
	p.Signer = nil
	replica := open()
	q := new(dns.Msg).SetQuestion(origin, dns.TypeSOA).SetEdns0(1232, true)
	if replica.TransferView(origin) != nil || replica.TransferView("other.") == nil || replica.Answer(t.Context(), q, authdns.Client{}).Rcode != dns.RcodeServerFailure {
		t.Fatal("isolation")
	}
	p.Signer = signer
	writer := open()
	if e = writer.Resign(t.Context(), 2, "recover", origin); e != nil {
		t.Fatal(e)
	}
	p.Signer = nil
	if e = replica.Sync(t.Context()); e != nil {
		t.Fatal(e)
	}
	r := replica.Answer(t.Context(), q, authdns.Client{})
	if replica.Revision() != 3 || len(r.Answer) != 2 || r.Answer[0].(*dns.SOA).Serial != 2 {
		t.Fatal(r)
	}
}

func TestManualDigest(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "manual"))
	s := connect(t, db, "manual", authdns.SigningPolicy{})
	seed(t, s)
	z, v, _ := s.ZoneInput(origin)
	z.Records[0].(*dns.SOA).Serial++
	md, err := authdns.ZoneDigest(origin, z.Records, 1)
	if err != nil {
		t.Fatal(err)
	}
	z.Records = append(z.Records, md)
	if err = s.Commit(t.Context(), v, "edit", z); err != nil {
		t.Fatal(err)
	}
	z.Records[0].(*dns.SOA).Serial++
	if err = s.Commit(t.Context(), v+1, "edit", z); err == nil {
		t.Fatal("published stale digest")
	}
}

func TestCompactedReplay(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "checkpoint"))
	store, err := New(db, "view")
	if err != nil {
		t.Fatal(err)
	}
	s := connect(t, db, "view", authdns.SigningPolicy{})
	seed(t, s)
	replica := connect(t, db, "view", authdns.SigningPolicy{})
	for range 100 {
		cfg, v, _ := s.ZoneInput(origin)
		cfg.Records[0].(*dns.SOA).Serial++
		if err = s.Commit(t.Context(), v, "edit", cfg); err != nil {
			t.Fatal(err)
		}
	}
	if entries, _ := store.Read(t.Context(), 0); len(entries) >= 100 {
		t.Error("unbounded log")
	}
	if err = replica.Sync(t.Context()); err != nil || replica.Revision() != 101 {
		t.Fatal(err)
	}
	if err = s.Delete(t.Context(), 101, "edit", origin); err != nil {
		t.Fatal(err)
	}
	if cold := connect(t, db, "view", authdns.SigningPolicy{}); cold.Revision() != 102 || cold.TransferView(origin) != nil {
		t.Fatal("lost tombstone")
	}
}

func TestRebuildCheckpoint(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "log"))
	seed(t, connect(t, db, "old", authdns.SigningPolicy{}))
	if err := db.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("old")).DeleteBucket([]byte("current")) }); err != nil {
		t.Fatal(err)
	}
	if _, rev, ok := connect(t, db, "old", authdns.SigningPolicy{}).ZoneInput(origin); !ok || rev != 1 {
		t.Fatal(rev, ok)
	}
}

// A reader behind the retained window learns refused names from the checkpoint.
func TestRefusedNameCheckpoint(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "zones"))
	writer := connect(t, db, "catalog", authdns.SigningPolicy{})
	seed(t, writer)
	const closed = "closed." + origin
	if err := writer.Commit(t.Context(), 1, "", authdns.ZoneConfig{Origin: closed, Refused: true}); err != nil {
		t.Fatal(err)
	}
	store, err := New(db, "catalog")
	if err != nil {
		t.Fatal(err)
	}
	store.Retention = 1
	if err = store.Append(t.Context(), authdns.Entry{Revision: 3, Origin: "other.", Refused: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Read(t.Context(), 0); !errors.Is(err, authdns.ErrCompacted) {
		t.Fatal(err)
	}
	reader := connect(t, db, "catalog", authdns.SigningPolicy{})
	zones, revision := reader.Zones()
	if revision != 3 || !slices.Equal(zones, []authdns.ZoneInfo{{Origin: closed, Refused: true}, {Origin: origin}, {Origin: "other.", Refused: true}}) {
		t.Fatal(zones, revision)
	}
	if reply := reader.Answer(t.Context(), new(dns.Msg).SetQuestion("www."+closed, dns.TypeA), authdns.Client{}); reply.Rcode != dns.RcodeRefused {
		t.Fatal(reply)
	}
}
