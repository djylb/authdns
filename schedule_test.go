package authdns

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
)

func TestRunSignerDuePolicy(t *testing.T) {
	t.Run("unchanged NextChange", func(t *testing.T) { testDuePolicy(t, false) })
	t.Run("new deadline reached during signing", func(t *testing.T) { testDuePolicy(t, true) })
}

func testDuePolicy(t *testing.T, move bool) {
	t.Helper()
	_, zone, clock := fixtureServer(t, false)
	key, err := dnssec.Generate(zone.origin, dns.ED25519, 300)
	if err != nil {
		t.Fatal(err)
	}
	due := clock.Now().Add(-time.Hour)
	log := new(memoryEntries)
	calls := 0
	policy := func(context.Context, string) (SigningPolicy, error) {
		calls++
		if calls > 3 {
			return SigningPolicy{}, ErrUnavailable
		}
		if move && calls == 2 {
			due = clock.Now().Add(time.Millisecond)
		}
		clock.Advance(time.Millisecond)
		signer, e := dnssec.New(dnssec.Config{Clock: clock, Keys: []dnssec.Key{key}, NextChange: due})
		return SigningPolicy{Signer: signer, Trust: []*dns.DS{key.DNSKEY.ToDS(dns.SHA256)}}, e
	}
	s, err := Open(t.Context(), Config{Clock: clock}, DatabaseOptions{Store: log, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Commit(t.Context(), 0, "", ZoneConfig{Origin: zone.origin, Records: zone.Records()}); err != nil {
		t.Fatal(err)
	}
	before := s.Revision()
	if err = s.RunSigner(t.Context(), zone.origin); !errors.Is(err, dnssec.ErrConfig) {
		t.Fatal("expected a stalled policy error", err)
	}
	if calls != 2 || s.Revision() != before+1 || len(log.entries) != 2 || s.view.Load().zones[zone.origin].Serial() != zone.Serial()+1 {
		t.Fatalf("policy calls %d, revision %d, commits %d", calls, s.Revision(), len(log.entries))
	}
	if got := s.RefreshAt(zone.origin); !got.Equal(due) {
		t.Fatal("moved policy deadline", got)
	}
}
