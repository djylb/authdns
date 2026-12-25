package transaction

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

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

// A server signs NOTAUTH for a zone that is not its own; the code is part of
// what the MAC covers.
func TestVerifyReplyNotAuth(t *testing.T) {
	credential := Credential{Algorithm: dns.HmacSHA256, Secret: "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="}
	for _, request := range []string{"", strings.Repeat("ab", 32)} {
		m := &dns.Msg{Response: true, Opcode: dns.OpcodeUpdate, Rcode: dns.RcodeNotAuth}
		m.SetTsig("key.", dns.HmacSHA256, 300, 1)
		raw, _, err := Pack(m, credential.Secret, request, false)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.Unpack(raw); err != nil {
			t.Fatal(err)
		}
		verify := func(raw []byte) error {
			return VerifyReply(raw, m.IsTsig(), "key.", credential, time.Unix(1, 0), request, nil, false)
		}
		if err = verify(slices.Clone(raw)); err != nil {
			t.Fatal(err)
		}
		raw[3] ^= dns.RcodeRefused ^ dns.RcodeNotAuth
		if err = verify(raw); !errors.Is(err, dns.ErrSig) {
			t.Fatalf("another code: %v", err)
		}
	}
}
