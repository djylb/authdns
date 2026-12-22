package authdns_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/miekg/dns"
)

// An application that owns its records accepts dynamic updates and offers
// transfers without a zone store.
func ExampleNewUpdateHandler() {
	origin := "example.test."
	records, err := authdns.ParseZone(strings.NewReader(`
@ 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30
@ 300 IN NS ns.example.test.
ns 300 IN A 192.0.2.53
`), origin, authdns.ImportLimits{})
	if err != nil {
		panic(err)
	}
	server := authdns.New(authdns.Config{})
	publish := func(next []dns.RR) error {
		zone, compileErr := authdns.Compile(authdns.ZoneConfig{Origin: origin, Records: next, Transfer: true})
		if compileErr != nil {
			return compileErr
		}
		return server.Publish(zone)
	}
	if err = publish(records); err != nil {
		panic(err)
	}

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	key := tsig.Key{Name: "client.example.", Secret: base64.StdEncoding.EncodeToString(secret)}
	source := netip.MustParsePrefix("192.0.2.0/24")
	authorize, err := authdns.AuthorizeRules(authdns.UpdateRule{Prefix: source, KeyName: key.Name, Origin: origin, Owner: "hosts.example.test.", Below: true})
	if err != nil {
		panic(err)
	}
	var mu sync.Mutex
	updates, err := authdns.NewUpdateHandler(authdns.UpdateConfig{
		Policy: authdns.UpdatePolicy{Keys: []tsig.Key{key}, Authorize: authorize},
		Commit: func(_ context.Context, request authdns.UpdateRequest) error {
			mu.Lock()
			defer mu.Unlock()
			if checkErr := request.Check(records); checkErr != nil {
				return checkErr
			}
			next, changed, applyErr := request.Apply(records)
			if applyErr != nil || !changed {
				return applyErr
			}
			// Store next durably here, before publishing it.
			if publishErr := publish(next); publishErr != nil {
				return publishErr
			}
			records = next
			return nil
		},
	})
	if err != nil {
		panic(err)
	}
	transfers, err := transfer.New(transfer.Config{Current: server.TransferView, Policy: transfer.Policy{
		Keys: []tsig.Key{key}, Peers: []transfer.Peer{{Prefix: source, KeyName: key.Name, Zones: []string{origin}}},
	}})
	if err != nil {
		panic(err)
	}
	// Pass both handlers to a listener. Replace their keys and rules later with
	// SetPolicy.
	options := authdns.NetworkOptions{Updates: updates, Transfers: transfers}

	message := new(dns.Msg).SetUpdate(origin)
	record, err := dns.NewRR("printer.hosts.example.test. 60 IN A 192.0.2.7")
	if err != nil {
		panic(err)
	}
	message.Insert([]dns.RR{record})
	packet, _, err := dns.TsigGenerate(message.SetTsig(key.Name, dns.HmacSHA256, 300, time.Now().Unix()), key.Secret, "", false)
	if err != nil {
		panic(err)
	}
	client := authdns.Client{Address: netip.MustParseAddr("192.0.2.80")}
	encoded, err := options.Updates.ServeUpdate(context.Background(), packet, client)
	if err != nil {
		panic(err)
	}
	reply := new(dns.Msg)
	if err = reply.Unpack(encoded); err != nil {
		panic(err)
	}
	answer := server.Answer(context.Background(), new(dns.Msg).SetQuestion(record.Header().Name, dns.TypeA), client)
	fmt.Println(dns.RcodeToString[reply.Rcode], len(answer.Answer))
	// Output: NOERROR 1
}
