// Package catalogzone produces and consumes RFC 9432 version 2 catalogs.
// Catalogs describe membership. A local policy must authorize each origin
// and choose its data source independently of the catalog's contents.
package catalogzone

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

// ErrCatalog indicates inconsistent catalog data.
var ErrCatalog = errors.New("catalogzone: invalid catalog")

// Member uses a stable single-label ID. TransferTo is the optional coo target.
type Member struct {
	ID         string
	Origin     string
	TransferTo string
	// Groups contains one TXT RDATA per group. Each inner slice preserves
	// the ordered character strings within that record (RFC 9432 section 4.3.2).
	Groups [][]string
}

// Build adds the schema and member properties to an ordinary SOA/NS image.
func Build(origin string, authority []dns.RR, members []Member) (*transfer.Snapshot, error) {
	name, err := authdns.Name(origin)
	if err != nil {
		return nil, err
	}
	suffix := strings.TrimPrefix(name, ".")
	header := func(label string, kind uint16) dns.RR_Header {
		return dns.RR_Header{Name: label + "." + suffix, Class: dns.ClassINET, Rrtype: kind}
	}
	records := append(slices.Clone(authority), &dns.TXT{Hdr: header("version", dns.TypeTXT), Txt: []string{"2"}})
	for _, m := range members {
		if m.ID == "" || dns.CountLabel(m.ID) != 1 || dns.IsFqdn(m.ID) {
			return nil, ErrCatalog
		}
		owner := m.ID + ".zones"
		target, e := authdns.Name(m.Origin)
		if e != nil {
			return nil, e
		}
		records = append(records, &dns.PTR{Hdr: header(owner, dns.TypePTR), Ptr: target})
		if m.TransferTo != "" {
			dest, destErr := authdns.Name(m.TransferTo)
			if destErr != nil {
				return nil, destErr
			}
			records = append(records, &dns.PTR{Hdr: header("coo."+owner, dns.TypePTR), Ptr: dest})
		}
		for _, g := range m.Groups {
			if len(g) == 0 {
				return nil, ErrCatalog
			}
			records = append(records, &dns.TXT{Hdr: header("group."+owner, dns.TypeTXT), Txt: g})
		}
	}
	snap, err := transfer.NewSnapshot(name, records)
	if err != nil {
		return nil, err
	}
	parsed, err := Parse(snap)
	if err != nil || len(parsed) != len(members) {
		return nil, ErrCatalog
	}
	return snap, nil
}

// Parse reads one complete catalog, ignoring unknown properties. It rejects
// malformed known properties before exposing any changes.
func Parse(snap *transfer.Snapshot) (map[string]Member, error) {
	if snap == nil || snap.Origin() == "" {
		return nil, ErrCatalog
	}
	byID := make(map[string]Member)
	version := false
	for _, rr := range snap.Records() {
		labels := dns.SplitDomainName(rr.Header().Name)
		labels = labels[:len(labels)-dns.CountLabel(snap.Origin())]
		if len(labels) == 1 && labels[0] == "version" {
			if txt, ok := rr.(*dns.TXT); ok {
				if version || len(txt.Txt) != 1 || txt.Txt[0] != "2" {
					return nil, ErrCatalog
				}
				version = true
			}
			continue
		}
		if (len(labels) != 2 && len(labels) != 3) || labels[len(labels)-1] != "zones" {
			continue
		}
		id := labels[len(labels)-2]
		m := byID[id]
		m.ID = id
		switch {
		case len(labels) == 2:
			if ptr, ok := rr.(*dns.PTR); ok {
				target, err := authdns.Name(ptr.Ptr)
				if err != nil || target == snap.Origin() || m.Origin != "" {
					return nil, ErrCatalog
				}
				m.Origin = target
			}
		case labels[0] == "group":
			if txt, ok := rr.(*dns.TXT); ok {
				if len(txt.Txt) == 0 {
					return nil, ErrCatalog
				}
				m.Groups = append(m.Groups, txt.Txt)
			}
		case labels[0] == "coo":
			if ptr, ok := rr.(*dns.PTR); ok {
				dest, err := authdns.Name(ptr.Ptr)
				if err != nil || m.TransferTo != "" || dest == snap.Origin() {
					return nil, ErrCatalog
				}
				m.TransferTo = dest
			}
		}
		byID[id] = m
	}
	if !version {
		return nil, ErrCatalog
	}
	out := make(map[string]Member)
	for _, m := range byID {
		if m.Origin == "" {
			continue
		}
		if _, found := out[m.Origin]; found {
			return nil, ErrCatalog
		}
		slices.SortFunc(m.Groups, slices.Compare[[]string])
		out[m.Origin] = m
	}
	return out, nil
}

// Loader authorizes the member and returns a compiled publication. A true
// reset requires fresh state, including keys and any retained transfer base.
type Loader func(ctx context.Context, catalog string, member Member, reset bool) (*authdns.Zone, error)

type binding struct{ catalog, id string }

// Consumer is an isolated CatalogSource. Its zero value is ready for use.
// Concurrent calls may invoke Loader concurrently. A competing publication
// returns authdns.ErrRevision. Apply receives the complete set of
// configured, authenticated, unexpired catalogs with a monotonic revision.
type Consumer struct {
	mu       sync.RWMutex
	revision uint64
	owners   map[string]binding
	serials  map[string]uint32
	members  map[string]map[string]Member
	zones    []*authdns.Zone
}

// Apply reconciles memberships atomically. A name clash preserves its current
// owner unless both catalogs authorize the transfer. Report collisions through
// the returned list. On any load error the preceding image remains intact.
func (c *Consumer) Apply(ctx context.Context, revision uint64, snapshots []*transfer.Snapshot, load Loader) ([]string, error) {
	c.mu.RLock()
	before, owners, serials, previous := c.revision, c.owners, c.serials, c.members
	c.mu.RUnlock()
	if load == nil {
		return nil, authdns.ErrConfig
	}
	if revision <= before {
		return nil, authdns.ErrRevision
	}
	catalogs := make(map[string]map[string]Member)
	nextSerials := make(map[string]uint32)
	choices := make(map[string][]string)
	for _, snap := range snapshots {
		members, err := Parse(snap)
		if err != nil {
			return nil, err
		}
		name := snap.Origin()
		if catalogs[name] != nil {
			return nil, ErrCatalog
		}
		if last, ok := serials[name]; ok && !transfer.SerialAfter(snap.Serial(), last) && (last != snap.Serial() || !maps.EqualFunc(previous[name], members, sameMember)) {
			return nil, authdns.ErrRevision
		}
		catalogs[name] = members
		nextSerials[name] = snap.Serial()
		for member := range members {
			choices[member] = append(choices[member], name)
		}
	}
	zones := make([]*authdns.Zone, 0, len(choices))
	next := make(map[string]binding)
	var conflicts []string
	for _, name := range slices.Sorted(maps.Keys(choices)) {
		old, known := owners[name]
		owner := old.catalog
		current, present := catalogs[owner][name]
		sources := choices[name]
		switch {
		case present:
			prior := previous[owner][name]
			target := current.TransferTo
			base, existed := serials[target]
			if _, migrating := catalogs[target][name]; migrating && prior.ID == current.ID && prior.TransferTo == target && (!existed || transfer.SerialAfter(nextSerials[target], base)) {
				owner = current.TransferTo
			} else if len(sources) > 1 {
				conflicts = append(conflicts, name)
			}
		case len(sources) == 1:
			owner = sources[0]
		default:
			conflicts = append(conflicts, name)
			continue
		}
		m := catalogs[owner][name]
		reset := !known || m.ID != old.id || !present
		m.Groups = slices.Clone(m.Groups)
		for i := range m.Groups {
			m.Groups[i] = slices.Clone(m.Groups[i])
		}
		zone, err := load(ctx, owner, m, reset)
		if err != nil {
			return nil, err
		}
		if zone == nil || zone.Origin() != name {
			return nil, ErrCatalog
		}
		next[name] = binding{catalog: owner, id: m.ID}
		zones = append(zones, zone)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.revision != before {
		return nil, authdns.ErrRevision
	}
	c.revision, c.owners, c.serials, c.zones, c.members = revision, next, nextSerials, zones, catalogs
	return conflicts, nil
}

// LoadCatalog implements authdns.CatalogSource for a dedicated member view.
func (c *Consumer) LoadCatalog(ctx context.Context, after uint64) (authdns.CatalogUpdate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := authdns.CatalogUpdate{Revision: c.revision}
	if after != c.revision {
		out.Zones = slices.Clone(c.zones)
	}
	return out, ctx.Err()
}

func sameMember(a, b Member) bool {
	return a.ID == b.ID && a.Origin == b.Origin && a.TransferTo == b.TransferTo && slices.EqualFunc(a.Groups, b.Groups, slices.Equal[[]string])
}

// Checkpoint records ownership and the two catalog versions involved in a
// pending transfer. Persist it together with the authenticated catalog images.
type Checkpoint struct {
	Revision uint64
	Owners   map[string]string
	Serials  map[string]uint32
}

// Checkpoint returns detached state for recovery.
func (c *Consumer) Checkpoint() Checkpoint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	state := Checkpoint{Revision: c.revision, Owners: make(map[string]string, len(c.owners)), Serials: maps.Clone(c.serials)}
	for name, b := range c.owners {
		state.Owners[name] = b.catalog
	}
	return state
}

// Restore reloads a saved generation from the same set of authenticated
// catalog snapshots. Apply a newer generation separately so a pending COO
// cannot take effect at the saved target serial.
func Restore(ctx context.Context, state Checkpoint, snapshots []*transfer.Snapshot, load Loader) (*Consumer, error) {
	if state.Revision == 0 || len(state.Serials) != len(snapshots) {
		return nil, authdns.ErrRevision
	}
	c := &Consumer{owners: make(map[string]binding), serials: maps.Clone(state.Serials), members: make(map[string]map[string]Member)}
	for _, snap := range snapshots {
		members, err := Parse(snap)
		if err != nil {
			return nil, err
		}
		name := snap.Origin()
		if serial, ok := state.Serials[name]; !ok || serial != snap.Serial() || c.members[name] != nil {
			return nil, authdns.ErrRevision
		}
		c.members[name] = members
	}
	for name, owner := range state.Owners {
		m, ok := c.members[owner][name]
		if !ok {
			return nil, ErrCatalog
		}
		c.owners[name] = binding{catalog: owner, id: m.ID}
	}
	if _, err := c.Apply(ctx, state.Revision, snapshots, load); err != nil {
		return nil, err
	}
	return c, nil
}
