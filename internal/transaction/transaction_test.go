package transaction

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestTransactionSections(t *testing.T) {
	opt := new(dns.Msg).SetEdns0(1232, false).IsEdns0()
	tsig := new(dns.Msg).SetTsig("key.", dns.HmacSHA256, 300, 1).IsTsig()
	sig := &dns.SIG{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG}}
	data := &dns.TXT{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeTXT}, Txt: []string{"data"}}
	oldSig := *sig
	oldSig.TypeCovered = dns.TypeTXT
	for _, tc := range []struct {
		name      string
		opcode    int
		ns, extra []dns.RR
		code      int
	}{
		{"UPDATE with OPT between data", dns.OpcodeUpdate, nil, []dns.RR{data, opt, &oldSig, tsig}, 0},
		{"UPDATE with SIG(0)", dns.OpcodeUpdate, nil, []dns.RR{data, opt, sig}, 0},
		{"NOTIFY with ignored records", dns.OpcodeNotify, []dns.RR{data}, []dns.RR{opt, data, tsig}, 0},
		{"OPT in authority", dns.OpcodeNotify, []dns.RR{opt}, nil, dns.RcodeFormatError},
		{"TSIG in authority", dns.OpcodeNotify, []dns.RR{tsig}, nil, dns.RcodeFormatError},
		{"SIG(0) in authority", dns.OpcodeNotify, []dns.RR{sig}, nil, dns.RcodeFormatError},
		{"unsupported SIG(0)", dns.OpcodeNotify, nil, []dns.RR{data, sig}, dns.RcodeFormatError},
		{"duplicate OPT", dns.OpcodeUpdate, nil, []dns.RR{opt, data, opt, tsig}, dns.RcodeFormatError},
		{"misplaced TSIG", dns.OpcodeNotify, nil, []dns.RR{tsig, data}, dns.RcodeFormatError},
		{"duplicate TSIG", dns.OpcodeUpdate, nil, []dns.RR{tsig, data, tsig}, dns.RcodeFormatError},
		{"misplaced SIG(0)", dns.OpcodeUpdate, nil, []dns.RR{sig, data}, dns.RcodeFormatError},
		{"duplicate SIG(0)", dns.OpcodeUpdate, nil, []dns.RR{sig, data, sig}, dns.RcodeFormatError},
		{"mixed signatures", dns.OpcodeUpdate, nil, []dns.RR{sig, tsig}, dns.RcodeFormatError},
		{"transfer additional data", dns.OpcodeQuery, nil, []dns.RR{data, opt, tsig}, dns.RcodeFormatError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &dns.Msg{Opcode: tc.opcode, Ns: tc.ns, Extra: tc.extra}
			if got := Sections(m); got != tc.code {
				t.Fatal(dns.RcodeToString[got])
			}
		})
	}
}

func TestSignedCookieTruncation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		size   int
		cookie bool
	}{
		{"answer too large before signing", 480, true},
		{"TSIG causes truncation", 380, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(dns.Msg).SetQuestion("example.", dns.TypeIXFR).SetEdns0(512, false)
			m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "010203040506070801020304050607080102030405060708"}}
			m.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeTXT}, Txt: []string{strings.Repeat("a", tc.size/2), strings.Repeat("b", tc.size/2)}}}
			m.SetTsig("key.", dns.HmacSHA256, 300, 1)
			if err := Fit(m, 512); err != nil || !m.Truncated || len(m.Answer) != 0 || m.IsTsig() == nil || (m.IsEdns0() != nil) != tc.cookie {
				t.Fatal(err, m)
			}
		})
	}
}
