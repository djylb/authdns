package authdns_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/djylb/authdns"
	"github.com/miekg/dns"
)

func Example() {
	records, err := authdns.ParseZone(strings.NewReader(`
@ 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 30
@ 300 IN NS ns.example.test.
ns 300 IN A 192.0.2.53
www 60 IN A 192.0.2.1
`), "example.test.", authdns.ImportLimits{})
	if err != nil {
		panic(err)
	}
	zone, err := authdns.Compile(authdns.ZoneConfig{Origin: "example.test.", Records: records})
	if err != nil {
		panic(err)
	}
	server := authdns.New(authdns.Config{})
	if err = server.Publish(zone); err != nil {
		panic(err)
	}
	request := new(dns.Msg)
	request.SetQuestion("www.example.test.", dns.TypeA)
	reply := server.Answer(context.Background(), request, authdns.Client{})
	fmt.Println(reply.Authoritative, reply.Answer[0].Header().Name, reply.Answer[0].Header().Ttl)
	// Output: true www.example.test. 60
}
