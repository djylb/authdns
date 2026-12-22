package authdns

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/internal/digest"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

// Entry is one committed change. Wire contains concatenated uncompressed
// records including proofs and signatures. A tombstone has Remove set.
type Entry struct {
	MaxAliasHops int `json:"maxAliasHops,omitempty"`
	// Input is the editable primary image, excluding generated records.
	Input      []byte `json:"input,omitempty"`
	snapshot   *transfer.Snapshot
	compiled   *Zone
	RefreshAt  time.Time `json:"refreshAt"`
	ValidUntil time.Time `json:"validUntil"`
	At         time.Time `json:"at"`
	Origin     string    `json:"origin"`
	Actor      string    `json:"actor"`
	Wire       []byte    `json:"wire"`
	Revision   uint64    `json:"revision"`
	Renew      bool      `json:"renew"`
	Remove     bool      `json:"remove"`
}

// ZoneStore is an ordered durable log for one isolated view. Append must
// atomically test Revision == head+1 and commit, or return ErrRevision.
// Read returns entries in order after the cursor, from a consistent snapshot.
type ZoneStore interface {
	Read(ctx context.Context, after uint64) ([]Entry, error)
	Append(ctx context.Context, entry Entry) error
}

// CheckpointStore maintains one complete current entry per live zone and
// returns ErrCompacted for cursors older than its retained suffix.
type CheckpointStore interface {
	ZoneStore
	Checkpoint(ctx context.Context) (entries []Entry, revision uint64, err error)
}

// RenewEntry materializes a lease change for a durable checkpoint.
func RenewEntry(previous, renewal Entry) (Entry, error) {
	if previous.Origin != renewal.Origin || previous.Remove || previous.Renew || len(renewal.Wire) != 0 || !renewal.Renew || renewal.Remove || renewal.ValidUntil.IsZero() {
		return Entry{}, ErrRevision
	}
	previous.ValidUntil = renewal.ValidUntil
	previous.Revision = renewal.Revision
	return previous, nil
}

// SigningPolicy supplies a private handle only on the writer. Readers need
// only Trust. Nonempty Trust requires signed imports for this origin.
type SigningPolicy struct {
	// ZoneMD selects RFC 8976 SIMPLE hash algorithms. Writers regenerate the
	// apex digests on each commit. Readers require a matching configured digest.
	ZoneMD []uint8
	// Signals replaces apex CDS/CDNSKEY on each commit when non-nil.
	Signals []dns.RR
	Signer  dnssec.Publisher
	Trust   []*dns.DS
	Denial  dnssec.DenialMode
}

// DatabaseOptions configures a transactional server. Policy runs off the query
// path and may obtain signing handles from a deployment-specific key store.
// Concurrent calls to Commit and Sync can invoke Policy concurrently.
type DatabaseOptions struct {
	Store   ZoneStore
	Policy  func(context.Context, string) (SigningPolicy, error)
	Journal transfer.StoreOptions
}

type database struct {
	wake    chan struct{}
	flights map[string]*refreshCall
	writing chan struct{}
	options DatabaseOptions
	mu      sync.Mutex
}

// Open replays a transactional catalog. Use Commit, Delete and Sync on this
// server. Direct changes to the local catalog are disabled.
func Open(ctx context.Context, config Config, options DatabaseOptions) (*Server, error) {
	if options.Store == nil {
		return nil, ErrConfig
	}
	journal, err := transfer.NewStore(options.Journal)
	if err != nil {
		return nil, err
	}
	s := New(config)
	s.db = &database{options: options, wake: make(chan struct{}), flights: make(map[string]*refreshCall)}
	s.view.Store(&catalog{zones: make(map[string]*Zone), journal: journal})
	if err = s.Sync(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// TransferView supplies transfer.Config.Current from the same atomic pointer
// as query processing. Expired publications cannot start a transfer.
func (s *Server) TransferView(origin string) *transfer.View {
	name, err := Name(origin)
	if err != nil {
		return nil
	}
	v := s.view.Load()
	z := v.zones[name]
	if z == nil || v.journal == nil || !z.validUntil.IsZero() && !s.clock.Now().Before(z.validUntil) {
		return nil
	}
	return v.journal.View()
}

func (d *database) policy(ctx context.Context, origin string) (SigningPolicy, error) {
	if d.options.Policy == nil {
		return SigningPolicy{}, nil
	}
	return d.options.Policy(ctx, origin)
}

// Commit replaces a complete zone at the specified catalog revision. The
// policy owns signing. Supply unsigned static records and a newer SOA.
func (s *Server) Commit(ctx context.Context, expected uint64, actor string, config ZoneConfig) error {
	if s.db == nil || config.Signer != nil || len(config.Dynamic) != 0 || config.Denial != dnssec.NSEC {
		return ErrZone
	}
	if expected != s.Revision() {
		return ErrRevision
	}
	return s.commit(ctx, expected, actor, config)
}

func (s *Server) commit(ctx context.Context, expected uint64, actor string, config ZoneConfig) error {
	origin, err := Name(config.Origin)
	if err != nil {
		return err
	}
	policy, err := s.db.policy(ctx, origin)
	if err != nil {
		return err
	}
	if current := s.view.Load().zones[origin]; current != nil && current.signed != nil && policy.Signer == nil {
		return dnssec.ErrKey
	}
	if (policy.Signer == nil) != (len(policy.Trust) == 0) {
		return dnssec.ErrKey
	}
	source := config.Records
	if policy.Signals != nil {
		if policy.Signer == nil {
			return dnssec.ErrKey
		}
		for _, rr := range policy.Signals {
			switch rr.(type) {
			case *dns.CDS, *dns.CDNSKEY:
			default:
				return dnssec.ErrKey
			}
			if !rrcheck.TypeMatches(rr) || dns.CanonicalName(rr.Header().Name) != origin {
				return dnssec.ErrKey
			}
		}
		config.Records = slices.DeleteFunc(slices.Clone(config.Records), func(rr dns.RR) bool {
			return !rrcheck.IsNil(rr) && (rr.Header().Rrtype == dns.TypeCDS || rr.Header().Rrtype == dns.TypeCDNSKEY)
		})
		config.Records = append(config.Records, policy.Signals...)
	}
	if len(policy.ZoneMD) > 0 {
		config.Records, err = digestInput(origin, config.Records, policy.ZoneMD)
		if err != nil {
			return err
		}
	}
	config.Signer, config.Denial = policy.Signer, policy.Denial
	var keys []dns.RR
	if policy.Signer != nil {
		keys = policy.Signer.DNSKEYs()
		if len(keys) == 0 {
			return dnssec.ErrKey
		}
	}
	z, err := compileZone(config, keys, nil)
	if err != nil {
		return err
	}
	image, err := z.ExportSnapshot()
	if err != nil {
		return err
	}
	if len(policy.ZoneMD) > 0 {
		if err = finishDigests(origin, &image, policy.Signer); err != nil {
			return err
		}
	}
	var input []byte
	if policy.Signer != nil || len(policy.ZoneMD) > 0 {
		input, err = packRecords(source)
		if err != nil {
			return err
		}
		z = nil
	}
	return s.publishRecords(ctx, expected, actor, origin, config.ValidUntil, config.MaxAliasHops, image, &policy, input, z)
}

func packRecords(records []dns.RR) ([]byte, error) {
	var wire []byte
	for _, rr := range records {
		if rrcheck.IsNil(rr) {
			return nil, ErrZone
		}
		start := len(wire)
		wire = append(wire, make([]byte, dns.Len(rr))...)
		end, err := dns.PackRR(dns.Copy(rr), wire, start, nil, false)
		if err != nil {
			return nil, err
		}
		wire = wire[:end]
	}
	return wire, nil
}

func unpackRecords(wire []byte) ([]dns.RR, error) {
	var records []dns.RR
	for offset := 0; offset < len(wire); {
		rr, end, err := dns.UnpackRR(wire, offset)
		if err != nil || end <= offset {
			return nil, ErrZone
		}
		records = append(records, rr)
		offset = end
	}
	return records, nil
}

func (s *Server) publishRecords(ctx context.Context, expected uint64, actor, origin string, until time.Time, maxHops int, image dnssec.SignedSnapshot, policy *SigningPolicy, input []byte, z *Zone) error {
	snap, err := transfer.NewSnapshot(origin, image.Records)
	if err != nil {
		return err
	}
	e := Entry{Actor: actor, At: s.clock.Now(), Revision: expected + 1, Origin: origin, ValidUntil: until, RefreshAt: image.RefreshAt, MaxAliasHops: maxHops, Input: input, Wire: snap.Wire(), snapshot: snap, compiled: z}
	return s.apply(ctx, []Entry{e}, true, policy, 0)
}

// Delete commits a tombstone and removes retained transfers for this origin.
func (s *Server) Delete(ctx context.Context, expected uint64, actor, origin string) error {
	if s.db == nil {
		return ErrZone
	}
	if expected != s.Revision() {
		return ErrRevision
	}
	name, err := Name(origin)
	if err != nil {
		return err
	}
	return s.apply(ctx, []Entry{{Revision: expected + 1, Actor: actor, At: s.clock.Now(), Origin: name, Remove: true}}, true, nil, 0)
}

// Sync consumes all visible commits in one publication. Readers retain their
// previous snapshot on any gap, policy error or validation failure.
func (s *Server) Sync(ctx context.Context) error {
	if s.db == nil {
		return ErrZone
	}
	after := s.Revision()
	store := s.db.options.Store
	durable, ok := store.(CheckpointStore)
	if !ok || after > 0 {
		changes, err := store.Read(ctx, after)
		if err == nil {
			return s.apply(ctx, changes, false, nil, 0)
		}
		if !ok || !errors.Is(err, ErrCompacted) {
			return err
		}
	}
	entries, head, err := durable.Checkpoint(ctx)
	if err != nil {
		return err
	}
	if head < after || head == 0 && len(entries) != 0 {
		return ErrRevision
	}
	return s.apply(ctx, entries, false, nil, head)
}

func (s *Server) apply(ctx context.Context, entries []Entry, write bool, pinned *SigningPolicy, head uint64) error {
	if len(entries) == 0 && head == 0 {
		return ctx.Err()
	}
	old := s.view.Load()
	next := &catalog{generation: old.generation + 1, revision: old.revision}
	if head != 0 {
		if old.revision > head {
			return ErrRevision
		}
		next.revision = head
		next.zones = make(map[string]*Zone, len(entries))
		var err error
		next.journal, err = transfer.NewStore(s.db.options.Journal)
		if err != nil {
			return err
		}
	} else {
		next.zones = maps.Clone(old.zones)
		next.journal = old.journal
	}
	batch := next.journal.Batch()
	latest := make(map[string]Entry)
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Revision == 0 || head == 0 && e.Revision != next.revision+1 || head != 0 && (e.Revision > head || latest[e.Origin].Revision != 0 || e.Remove || e.Renew) {
			return ErrRevision
		}
		name, err := Name(e.Origin)
		if err != nil || name != e.Origin {
			return ErrZone
		}
		if head == 0 {
			next.revision = e.Revision
		}
		if e.Renew {
			if _, ok := batch.Load(name); !ok || e.Remove || len(e.Wire) > 0 || e.ValidUntil.IsZero() {
				return ErrZone
			}
			if previous, found := latest[name]; found && !previous.Renew {
				e, err = RenewEntry(previous, e)
				if err != nil {
					return err
				}
			} else {
				// Only the lease changes. Keep the original publication time
				// for signature verification during replay.
				prior := old.zones[name]
				e.At, e.RefreshAt, e.MaxAliasHops = prior.publishedAt, prior.refresh, prior.maxHops
			}
			latest[name] = e
			continue
		}
		if e.Remove {
			if len(e.Wire) != 0 || !batch.Remove(name) {
				return ErrZone
			}
			delete(next.zones, name)
			delete(latest, name)
			continue
		}
		snap := e.snapshot
		if snap == nil {
			records, unpackErr := unpackRecords(e.Wire)
			if unpackErr != nil {
				return unpackErr
			}
			snap, err = transfer.NewSnapshot(name, records)
			if err != nil {
				return err
			}
		}
		if err = batch.Publish(snap); err != nil {
			return err
		}
		latest[name] = e
	}
	next.journal = batch.Store()
	for name, e := range latest {
		snap, _ := next.journal.Load(name)
		var policy SigningPolicy
		var err error
		if pinned != nil {
			policy = *pinned
		} else {
			policy, err = s.db.policy(ctx, name)
			if err != nil {
				return err
			}
		}
		var records []dns.RR
		if e.compiled == nil || len(policy.ZoneMD) > 0 {
			records = snap.Records()
		}
		if len(policy.ZoneMD) > 0 {
			if err = digest.Validate(name, records, policy.ZoneMD); err != nil {
				return ErrZone
			}
		}
		var input []dns.RR
		if len(e.Input) > 0 {
			input, err = unpackRecords(e.Input)
			if err != nil {
				return err
			}
		}
		var z *Zone
		switch {
		case e.compiled != nil:
			z = e.compiled
		case len(policy.Trust) > 0:
			now := s.clock.Now()
			signed := SignedZoneConfig{Origin: name, Records: records, Now: now, Trust: policy.Trust, MaxAliasHops: e.MaxAliasHops}
			z, err = CompileSigned(signed)
			if err != nil && !write && !e.At.IsZero() && e.At.Before(now) {
				// Authenticate the persisted image at publication time. Its original
				// expiration still gates query, transfer and readiness paths.
				signed.Now = e.At
				z, err = CompileSigned(signed)
				if err == nil && z.validUntil.After(now) {
					return dnssec.ErrRRset
				}
			}
			if err == nil && !e.ValidUntil.IsZero() && e.ValidUntil.Before(z.validUntil) {
				z.validUntil = e.ValidUntil
			}
		case policy.Signer != nil:
			return dnssec.ErrKey
		default:
			z, err = Compile(ZoneConfig{Origin: name, Records: records, MaxAliasHops: e.MaxAliasHops, ValidUntil: e.ValidUntil})
		}
		if err != nil {
			return err
		}
		if len(input) > 0 {
			source, compileErr := Compile(ZoneConfig{Origin: name, Records: input, MaxAliasHops: e.MaxAliasHops})
			if compileErr != nil || source.Serial() != z.Serial() {
				return ErrZone
			}
			z.input = source.records
		}
		if e.Renew {
			z.input = old.zones[name].input
		}
		z.lease, z.refresh, z.publishedAt = e.ValidUntil, e.RefreshAt, e.At
		next.zones[name] = z
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if write {
		// Reserve only the durable compare-and-swap. Policy and signer
		// callbacks run before reservation and outside the publication lock.
		d := s.db
		d.mu.Lock()
		if active := d.writing; active != nil {
			d.mu.Unlock()
			select {
			case <-active:
				return ErrRevision
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if s.view.Load() != old {
			d.mu.Unlock()
			return ErrRevision
		}
		d.writing = make(chan struct{})
		d.mu.Unlock()
		defer func() { d.mu.Lock(); close(d.writing); d.writing = nil; d.mu.Unlock() }()
		e := entries[0]
		e.compiled = nil
		e.snapshot = nil
		if err := s.db.options.Store.Append(ctx, e); err != nil {
			return err
		}
	}
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if s.view.Load() != old {
		if write && s.Revision() >= next.revision {
			return nil
		}
		return ErrRevision
	}
	s.view.Store(next)
	close(s.db.wake)
	s.db.wake = make(chan struct{})
	return nil
}

// Secondary pulls one explicitly configured zone. Use a separate database
// from writable primaries. Notify can be passed to transfer.Config.OnNotify.
type Secondary struct {
	Server  *Server
	Fetcher *transfer.Fetcher
	Origin  string
	Primary transfer.Target
}

// Notify treats an authenticated NOTIFY as a hint. The source and origin
// must match the configured primary. The advertised serial is never trusted.
func (r Secondary) Notify(ctx context.Context, n transfer.Notice) error {
	name, err := Name(r.Origin)
	if err != nil || name != n.Origin || r.Primary.Address.Addr().Unmap() != n.Peer.Unmap() {
		return ErrZone
	}
	if r.Server == nil || r.Server.db == nil || r.Fetcher == nil {
		return ErrConfig
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	call, start := r.begin(name)
	if start {
		go r.complete(ctx, name, call)
	}
	return nil
}

type refreshCall struct {
	done chan struct{}
	wait time.Duration
	err  error
}

func (r Secondary) begin(name string) (*refreshCall, bool) {
	d := r.Server.db
	d.mu.Lock()
	defer d.mu.Unlock()
	if active := d.flights[name]; active != nil {
		return active, false
	}
	call := &refreshCall{done: make(chan struct{})}
	d.flights[name] = call
	return call, true
}

func (r Secondary) complete(ctx context.Context, name string, call *refreshCall) {
	call.wait, call.err = r.refresh(ctx, name)
	d := r.Server.db
	d.mu.Lock()
	delete(d.flights, name)
	close(call.done)
	d.mu.Unlock()
}

// WaitRefresh waits for an in-flight notification or scheduled refresh.
func (r Secondary) WaitRefresh(ctx context.Context) error {
	name, err := Name(r.Origin)
	if err != nil || r.Server == nil || r.Server.db == nil {
		return ErrConfig
	}
	d := r.Server.db
	d.mu.Lock()
	call := d.flights[name]
	d.mu.Unlock()
	if call == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-call.done:
		return call.err
	}
}

// Refresh performs AXFR initially, then IXFR. On success it renews the lease
// from SOA EXPIRE and returns the next refresh interval. On failure it keeps
// the previous publication and returns SOA RETRY when available.
func (r Secondary) Refresh(ctx context.Context) (time.Duration, error) {
	s := r.Server
	name, err := Name(r.Origin)
	if s == nil || s.db == nil || r.Fetcher == nil || err != nil {
		return 0, ErrConfig
	}
	call, start := r.begin(name)
	if start {
		r.complete(ctx, name, call)
	} else {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-call.done:
		}
	}
	return call.wait, call.err
}

func (r Secondary) refresh(ctx context.Context, name string) (time.Duration, error) {
	s := r.Server
	var err error
	old := s.view.Load()
	initial := old.zones[name]
	base, exists := old.journal.Load(name)
	var snap *transfer.Snapshot
	var retry time.Duration
	if exists {
		retry = time.Second * time.Duration(old.zones[name].soa.Retry)
		// The transfer base survives lease expiry. An unchanged SOA can
		// renew the lease only if the image still passes verification.
		snap, err = r.Fetcher.FetchIXFR(ctx, base, r.Primary)
	} else {
		snap, err = r.Fetcher.FetchAXFR(ctx, name, r.Primary)
	}
	if err != nil {
		return retry, err
	}
	records := snap.Records()
	soa := records[0].(*dns.SOA)
	if soa.Expire == 0 {
		return retry, ErrZone
	}
	now := s.clock.Now()
	until := now.Add(time.Second * time.Duration(soa.Expire))
	for {
		old = s.view.Load()
		if current, _ := old.journal.Load(name); current != base || old.zones[name] != initial {
			return retry, ErrRevision
		}
		e := Entry{Origin: name, Revision: old.revision + 1, Actor: r.Primary.KeyName, At: now, ValidUntil: until}
		if snap == base {
			e.Renew = true
		} else {
			e.Wire = snap.Wire()
			e.snapshot = snap
		}
		err = s.apply(ctx, []Entry{e}, true, nil, 0)
		if errors.Is(err, ErrRevision) && s.view.Load() != old && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return retry, err
		}
		break
	}
	return time.Second * time.Duration(soa.Refresh), nil
}

// RefreshAt returns the writer's next signing or rollover deadline. A zero
// time means no local signing work is scheduled for this zone.
func (s *Server) RefreshAt(origin string) time.Time {
	name, err := Name(origin)
	if err != nil {
		return time.Time{}
	}
	if zone := s.view.Load().zones[name]; zone != nil {
		return zone.refresh
	}
	return time.Time{}
}

// Resign obtains the latest policy, advances the SOA and commits a signed
// generation. Supply the view revision used to schedule this change.
func (s *Server) Resign(ctx context.Context, expected uint64, actor, origin string) error {
	if s.db == nil {
		return ErrZone
	}
	name, err := Name(origin)
	if err != nil {
		return err
	}
	v := s.view.Load()
	if expected != v.revision {
		return ErrRevision
	}
	zone := v.zones[name]
	if zone == nil || zone.signed == nil || !zone.lease.IsZero() && !s.clock.Now().Before(zone.lease) {
		return ErrZone
	}
	records := zone.editable()
	for _, record := range records {
		if soa, ok := record.(*dns.SOA); ok {
			soa.Serial = transfer.NextSerial(soa.Serial)
			break
		}
	}
	return s.commit(ctx, expected, actor, ZoneConfig{Origin: name, Records: records, MaxAliasHops: zone.maxHops, ValidUntil: zone.lease})
}

// Notify sends the current durable SOA to one explicitly authorized target.
// Retrying after a newer commit automatically advertises the latest serial.
func (s *Server) Notify(ctx context.Context, origin string, notifier *transfer.Notifier, target transfer.Target) error {
	name, err := Name(origin)
	if err != nil || s.db == nil || notifier == nil {
		return ErrZone
	}
	v := s.view.Load()
	zone := v.zones[name]
	if zone == nil || !zone.validUntil.IsZero() && !s.clock.Now().Before(zone.validUntil) {
		return ErrUnavailable
	}
	snap, ok := v.journal.Load(name)
	if !ok {
		return ErrZone
	}
	return notifier.Notify(ctx, snap, target)
}

// Origins returns the sorted names and revision of one catalog generation.
func (s *Server) Origins() ([]string, uint64) {
	v := s.view.Load()
	names := make([]string, 0, len(v.zones))
	for name := range v.zones {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, v.revision
}

// ZoneInput returns detached editable records, lease and the catalog revision
// from a single transactional publication, including for expired zones.
func (s *Server) ZoneInput(origin string) (ZoneConfig, uint64, bool) {
	v := s.view.Load()
	name, err := Name(origin)
	z := v.zones[name]
	if err != nil || s.db == nil || z == nil {
		return ZoneConfig{}, v.revision, false
	}
	records := z.editable()
	return ZoneConfig{Origin: name, Records: records, MaxAliasHops: z.maxHops, ValidUntil: z.lease}, v.revision, true
}

func (z *Zone) editable() []dns.RR {
	if z.input != nil {
		return cloneRecords(z.input)
	}
	return slices.DeleteFunc(z.Records(), func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeDNSKEY })
}
