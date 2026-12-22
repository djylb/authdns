package authdns

import (
	"context"
	"fmt"
	"maps"
	"slices"
)

// CatalogSource loads committed zone publications for a single catalog.
// LoadCatalog receives the last applied revision, or zero to request a full
// image. It may return an empty update with Revision == after when current.
// Implementations compile zones on the update path and use one monotonically
// increasing revision sequence, independent of individual SOA serials.
type CatalogSource interface {
	LoadCatalog(ctx context.Context, after uint64) (CatalogUpdate, error)
}

// CatalogUpdate describes a complete image (Base == 0) or a delta from Base.
// For a full image, supply a non-nil Zones slice, even to clear the catalog.
// A delta replaces entire zones and removes the listed origins atomically.
type CatalogUpdate struct {
	Base     uint64
	Revision uint64
	Zones    []*Zone
	Remove   []string
}

// Revision returns the external revision of the active catalog. A direct
// Publish, Replace or effective Remove clears it, requesting a full image
// on the next Reload. Use one authoritative source for each server.
func (s *Server) Revision() uint64 { return s.view.Load().revision }

// Reload fetches and applies one committed update without blocking queries.
// If another publisher wins during the load, Reload returns ErrRevision and
// discards the fetched update. The caller controls scheduling and retries.
func (s *Server) Reload(ctx context.Context, source CatalogSource) error {
	if s.db != nil {
		return ErrRevision
	}
	if source == nil {
		return fmt.Errorf("%w: missing catalog source", ErrZone)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	old := s.view.Load()
	update, err := source.LoadCatalog(ctx, old.revision)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if update.Revision == old.revision && update.Base == 0 && update.Zones == nil && len(update.Remove) == 0 {
		if s.view.Load() != old {
			return ErrRevision
		}
		return nil
	}
	if update.Revision <= old.revision || update.Base != 0 && update.Base != old.revision {
		return ErrRevision
	}
	index, changed, err := update.build(old)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	next, err := old.advance(index, update.Revision, changed...)
	if err != nil {
		return err
	}
	if !s.view.CompareAndSwap(old, next) {
		return ErrRevision
	}
	return nil
}

// build returns the next zone index and the origins that may differ.
func (u CatalogUpdate) build(old *catalog) (map[string]*Zone, []string, error) {
	changed, err := indexZones(u.Zones)
	if err != nil {
		return nil, nil, err
	}
	if u.Base == 0 {
		if u.Zones == nil || len(u.Remove) != 0 {
			return nil, nil, fmt.Errorf("%w: invalid full catalog", ErrZone)
		}
		return changed, origins(old.zones, changed), nil
	}
	index := maps.Clone(old.zones)
	names := slices.Collect(maps.Keys(changed))
	for _, origin := range u.Remove {
		name, nameErr := Name(origin)
		if nameErr != nil {
			return nil, nil, nameErr
		}
		if index[name] == nil || changed[name] != nil {
			return nil, nil, fmt.Errorf("%w: missing or conflicting removal of %s", ErrZone, name)
		}
		delete(index, name)
		names = append(names, name)
	}
	maps.Copy(index, changed)
	return index, names, nil
}
