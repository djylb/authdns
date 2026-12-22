package transfer

import (
	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/miekg/dns"
)

func sameName(name, canonical string) bool {
	normalized, err := dnsname.Canonical(name)
	return err == nil && normalized == canonical
}

func validRecordTypes(message *dns.Msg) bool {
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			if !rrcheck.TypeMatches(rr) {
				return false
			}
		}
	}
	return true
}
