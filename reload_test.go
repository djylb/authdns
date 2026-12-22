package authdns

import (
	"context"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

type testSource func(context.Context, uint64) (CatalogUpdate, error)

func (load testSource) LoadCatalog(ctx context.Context, after uint64) (CatalogUpdate, error) {
	return load(ctx, after)
}

func TestReloadFullAndDelta(t *testing.T) {
	_, zone, _ := fixtureServer(t, false)
	other, err := Compile(ZoneConfig{Origin: "other.example.test.", Records: recordsFor(t, `
other 300 IN SOA ns.other.example.test. hostmaster.other.example.test. 1 3600 600 86400 30
other 300 IN NS ns.other.example.test.
ns.other 300 IN A 192.0.2.53
`)})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Config{})
	apply := func(after uint64, update CatalogUpdate) {
		t.Helper()
		load := testSource(func(_ context.Context, current uint64) (CatalogUpdate, error) {
			if current != after {
				t.Fatalf("source got revision %d, want %d", current, after)
			}
			return update, nil
		})
		if loadErr := server.Reload(t.Context(), load); loadErr != nil {
			t.Fatal(loadErr)
		}
		if server.Revision() != update.Revision {
			t.Fatalf("unexpected revision %d", server.Revision())
		}
	}
	apply(0, CatalogUpdate{Revision: 42, Zones: []*Zone{zone}})
	apply(42, CatalogUpdate{Revision: 42})
	if server.Generation() != 1 {
		t.Fatal("no-op advanced local generation")
	}
	apply(42, CatalogUpdate{Base: 42, Revision: 55, Zones: []*Zone{other}, Remove: []string{"EXAMPLE.test"}})
	for _, name := range []string{"ns.other.example.test.", "www.example.test."} {
		reply := server.Answer(t.Context(), question(name, dns.TypeA, false), Client{})
		if reply.Authoritative != (name == "ns.other.example.test.") {
			t.Fatalf("unexpected answer after delta: %v", reply)
		}
	}
	if err = server.Publish(zone); err != nil || server.Revision() != 0 {
		t.Fatalf("manual update did not invalidate cursor: %v", err)
	}
	apply(0, CatalogUpdate{Revision: 64, Zones: []*Zone{}})
	if len(server.view.Load().zones) != 0 || server.Generation() != 4 {
		t.Fatal("empty full image did not clear the catalog atomically")
	}
}

func TestReloadRejectsStaleAndInvalidUpdates(t *testing.T) {
	server, zone, _ := fixtureServer(t, false)
	update := CatalogUpdate{Revision: 4, Zones: []*Zone{zone}}
	source := testSource(func(context.Context, uint64) (CatalogUpdate, error) { return update, nil })
	if err := server.Reload(t.Context(), source); err != nil {
		t.Fatal(err)
	}
	before := server.view.Load()
	for _, invalid := range []CatalogUpdate{
		{Revision: 3, Zones: []*Zone{}},
		{Revision: 4, Zones: []*Zone{zone}},
		{Revision: 5},
		{Revision: 5, Base: 2, Zones: []*Zone{zone}},
		{Revision: 5, Base: 4, Zones: []*Zone{zone, zone}},
		{Revision: 5, Base: 4, Zones: []*Zone{zone}, Remove: []string{zone.Origin()}},
		{Revision: 5, Base: 4, Remove: []string{zone.Origin(), "missing.test."}},
	} {
		update = invalid
		if err := server.Reload(t.Context(), source); err == nil || server.view.Load() != before {
			t.Fatalf("invalid update changed publication: %+v", invalid)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := server.Reload(ctx, testSource(func(context.Context, uint64) (CatalogUpdate, error) {
		cancel()
		return CatalogUpdate{Revision: 5, Zones: []*Zone{}}, nil
	})); !errors.Is(err, context.Canceled) || server.view.Load() != before {
		t.Fatalf("canceled update: %v", err)
	}
}

func TestReloadConcurrentPublisher(t *testing.T) {
	server, zone, _ := fixtureServer(t, false)
	started := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- server.Reload(t.Context(), testSource(func(context.Context, uint64) (CatalogUpdate, error) {
			close(started)
			<-resume
			return CatalogUpdate{Revision: 1, Zones: []*Zone{zone}}, nil
		}))
	}()
	<-started
	err := server.Remove(zone.Origin())
	close(resume)
	if loadErr := <-done; err != nil || !errors.Is(loadErr, ErrRevision) || len(server.view.Load().zones) != 0 {
		t.Fatalf("concurrent removal lost: remove=%v reload=%v", err, loadErr)
	}
}

func TestWatchKeepsLastValidImage(t *testing.T) {
	s, z, _ := fixtureServer(t, false)
	changes := make(chan struct{}, 1)
	changes <- struct{}{}
	close(changes)
	failures := 0
	err := s.Watch(t.Context(), testSource(func(_ context.Context, after uint64) (CatalogUpdate, error) {
		if after != 0 {
			return CatalogUpdate{}, ErrZone
		}
		return CatalogUpdate{Revision: 7, Zones: []*Zone{z}}, nil
	}), changes, func(error) { failures++ })
	if err != nil || failures != 1 || s.Revision() != 7 {
		t.Fatal(err, failures, s.Revision())
	}
}
