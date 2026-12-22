package sqlite

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/smart"
)

func TestCASAndRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zones.db")
	open := func(view string) *Store {
		s, err := Open(t.Context(), path, view)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if e := s.Close(); e != nil {
				t.Error(e)
			}
		})
		return s
	}
	a, b := open("first"), open("first")
	var wg sync.WaitGroup
	var result [2]error
	for i, s := range []*Store{a, b} {
		wg.Go(func() { result[i] = s.Append(t.Context(), authdns.Entry{Revision: 1, Origin: "example."}) })
	}
	wg.Wait()
	if (result[0] == nil) == (result[1] == nil) || !errors.Is(errors.Join(result[:]...), authdns.ErrRevision) {
		t.Fatal(result)
	}
	if e, err := b.Read(t.Context(), 0); err != nil || len(e) != 1 {
		t.Fatal(e, err)
	}
	if e, err := open("other").Read(t.Context(), 0); err != nil || len(e) != 0 {
		t.Fatal(e, err)
	}
	if r, err := b.Snapshot(t.Context(), 0); err != nil || r.Generation() != 0 {
		t.Fatal("missing evidence is an error", err)
	}
	frame := smart.HealthFrame{Generation: 1, Targets: map[uint64]smart.HealthState{9: {Availability: smart.Availability{State: smart.Up, FreshUntil: 100}}}}
	if err := a.PublishHealth(t.Context(), frame); err != nil {
		t.Fatal(err)
	}
	if err := b.PublishHealth(t.Context(), frame); !errors.Is(err, authdns.ErrRevision) {
		t.Fatal(err)
	}
	r, err := b.Snapshot(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if state, ok := r.Health(9); !ok || state.State != smart.Up {
		t.Fatal(state)
	}
}

func TestCheckpointCompaction(t *testing.T) {
	store, err := Open(t.Context(), filepath.Join(t.TempDir(), "zones.db"), "catalog")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := store.Close(); e != nil {
			t.Error(e)
		}
	}()
	store.Retention = 2
	for i := range uint64(5) {
		e := authdns.Entry{Revision: i + 1, Origin: "example.", Wire: []byte{1}}
		if i == 3 {
			e.Origin, e.Wire, e.Refused = "other.", nil, true
		}
		if i == 4 {
			e.Wire = nil
			e.Renew = true
			e.ValidUntil = time.Unix(100, 0)
		}
		if err = store.Append(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = store.Read(t.Context(), 1); !errors.Is(err, authdns.ErrCompacted) {
		t.Fatal(err)
	}
	if suffix, e := store.Read(t.Context(), 3); e != nil || len(suffix) != 2 {
		t.Fatal(suffix, e)
	}
	entries, head, err := store.Checkpoint(t.Context())
	if err != nil || head != 5 || len(entries) != 2 || entries[0].Renew || entries[0].ValidUntil.IsZero() || len(entries[0].Wire) != 1 || !entries[1].Refused {
		t.Fatal(entries, head, err)
	}
}

func TestRebuildCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	s, err := Open(t.Context(), path, "old")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []authdns.Entry{
		{Revision: 1, Origin: "example.", Wire: []byte{1}},
		{Revision: 2, Origin: "other.", Wire: []byte{2}},
		{Revision: 3, Origin: "example.", Renew: true, ValidUntil: time.Unix(30, 0)},
		{Revision: 4, Origin: "other.", Remove: true},
	} {
		if err = s.Append(t.Context(), e); err != nil {
			t.Fatal(errors.Join(err, s.Close()))
		}
	}
	_, err = s.db.ExecContext(t.Context(), "DROP TABLE authdns_live; DROP TABLE IF EXISTS authdns_checkpoint")
	if err = errors.Join(err, s.Close()); err != nil {
		t.Fatal(err)
	}
	s, err = Open(t.Context(), path, "old")
	if err != nil {
		t.Fatal(err)
	}
	entries, head, err := s.Checkpoint(t.Context())
	if err = errors.Join(err, s.Close()); err != nil || head != 4 || len(entries) != 1 || entries[0].ValidUntil.IsZero() || entries[0].Origin != "example." {
		t.Fatal(entries, head, err)
	}
}

func TestRollbackAndCursor(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "log"), "catalog")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := s.Close(); e != nil {
			t.Error(e)
		}
	}()
	s.Retention = 1
	entry := authdns.Entry{Origin: ".", Revision: 1, Wire: []byte{1}}
	if err = s.Append(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Read(ctx, 2); !errors.Is(err, authdns.ErrRevision) {
		t.Error("cursor ahead of durable head", err)
	}
	if _, err = s.db.ExecContext(ctx, "CREATE TEMP TRIGGER fail_prune BEFORE DELETE ON authdns_log BEGIN SELECT RAISE(ABORT, 'stop'); END"); err != nil {
		t.Fatal(err)
	}
	entry.Revision = 2
	if err = s.Append(ctx, entry); err == nil {
		t.Fatal("expected interrupted pruning")
	}
	entries, head, err := s.Checkpoint(ctx)
	if err != nil || head != 1 || len(entries) != 1 || entries[0].Revision != 1 {
		t.Fatal(entries, head, err)
	}
	log, err := s.Read(ctx, 0)
	if err != nil || len(log) != 1 || log[0].Revision != 1 {
		t.Fatal(log, err)
	}
}
