package authdns_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/boltstore"
	"github.com/djylb/authdns/dnssec"
	"github.com/miekg/dns"
	"go.etcd.io/bbolt"
)

func ExampleOpen() {
	ctx := context.Background()
	origin := "example.test."
	dir, err := os.MkdirTemp("", "authdns-example")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	db, err := bbolt.Open(filepath.Join(dir, "zones.db"), 0600, nil)
	if err != nil {
		panic(err)
	}
	defer func() { _ = db.Close() }()
	store, err := boltstore.New(db, "public")
	if err != nil {
		panic(err)
	}

	// Use a persistent key store and a separately authenticated trust anchor
	// for a production deployment. This temporary zone gets its own key.
	key, err := dnssec.Generate(origin, dns.ED25519, 300)
	if err != nil {
		panic(err)
	}
	signer, err := dnssec.New(dnssec.Config{Keys: []dnssec.Key{key}})
	if err != nil {
		panic(err)
	}
	trust, err := signer.DS(dns.SHA256)
	if err != nil {
		panic(err)
	}
	open := func(handle dnssec.Publisher) *authdns.Server {
		server, openErr := authdns.Open(ctx, authdns.Config{}, authdns.DatabaseOptions{
			Store: store,
			Policy: func(_ context.Context, name string) (authdns.SigningPolicy, error) {
				if name != origin {
					return authdns.SigningPolicy{}, authdns.ErrZone
				}
				return authdns.SigningPolicy{Signer: handle, Trust: trust, Denial: dnssec.NSEC3}, nil
			},
		})
		if openErr != nil {
			panic(openErr)
		}
		return server
	}
	primary, replica := open(signer), open(nil)
	records, err := authdns.ParseZone(strings.NewReader(`
@ 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30
@ 300 IN NS ns.example.test.
ns 300 IN A 192.0.2.53
www 60 IN A 192.0.2.1
`), origin, authdns.ImportLimits{})
	if err != nil {
		panic(err)
	}
	if err = primary.Commit(ctx, primary.Revision(), "publisher", authdns.ZoneConfig{Origin: origin, Records: records}); err != nil {
		panic(err)
	}
	if err = replica.Sync(ctx); err != nil {
		panic(err)
	}
	// Announce the node only after checking the installed revision and lease.
	fmt.Println(replica.Ready(primary.Revision(), time.Minute, origin))
	q := new(dns.Msg).SetQuestion("www.example.test.", dns.TypeA).SetEdns0(1232, true)
	reply := replica.Answer(ctx, q, authdns.Client{})
	for _, record := range reply.Answer {
		fmt.Println(dns.TypeToString[record.Header().Rrtype])
	}
	// Output:
	// true
	// A
	// RRSIG
}
