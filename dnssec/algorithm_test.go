package dnssec

import (
	"testing"

	"github.com/miekg/dns"
)

func TestEd448RFC8080(t *testing.T) {
	// RFC 8080 section 6.2, verified erratum 4935.
	parse := func(text string) dns.RR {
		rr, err := dns.NewRR("example.com. 3600 IN " + text)
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	pub := parse("DNSKEY 257 3 16 3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA").(*dns.DNSKEY)
	sig := parse("RRSIG MX 16 2 3600 1440021600 1438207200 9713 example.com. 3cPAHkmlnxcDHMyg7vFC34l0blBhuG1qpwLmjInI8w1CMB29FkEAIJUA0amxWndkmnBZ6SKiwZSAxGILn/NBtOXft0+Gj7FSvOKxE/07+4RQvE581N3Aj/JtIyaiYVdnYtyMWbSNyGEY2213WKsJlwEA").(*dns.RRSIG)
	if err := Verify(sig, pub, []dns.RR{parse("MX 10 MAIL.example.com.")}); err != nil {
		t.Fatal(err)
	}
}
