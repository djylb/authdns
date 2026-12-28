package authdns

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/transfer"
	"github.com/miekg/dns"
)

func TestQueryTSIG(t *testing.T) {
	server, zone, clock := fixtureServer(t, false)
	keys := memoryKeys(1)
	// A shared suffix exercises the uncompressed TSIG owner on a compressed answer.
	keys[0].Name = zone.Origin()
	handler, err := transfer.New(transfer.Config{Policy: transfer.Policy{Keys: keys}})
	if err != nil {
		t.Fatal(err)
	}
	options := NetworkOptions{Transfers: handler}
	key := keys[0]
	now := clock.Now().Unix()
	for _, tr := range []Transport{UDP, TCP, DoT, DoH, DoQ} {
		t.Run(tr.String(), func(t *testing.T) {
			q := question(zone.Origin(), dns.TypeSOA, tr != DoQ)
			q.Id = 0
			if tr != DoQ {
				q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_PADDING{}}
			}
			q.SetTsig(key.Name, dns.HmacSHA256, 300, now)
			raw, mac, e := dns.TsigGenerate(q, key.Secret, "", false)
			if e != nil {
				t.Fatal(e)
			}
			reply, e := server.AppendReplyWithOptions(t.Context(), nil, raw, Client{Transport: tr}, options)
			var r dns.Msg
			if e != nil || r.Unpack(reply) != nil || !r.Authoritative || len(r.Answer) != 1 || r.IsTsig() == nil || len(r.Extra) != 2 {
				t.Fatal(e, &r)
			}
			opt := r.IsEdns0()
			if opt == nil || opt.Do() != (tr != DoQ) || tr.IsEncrypted() && len(reply)%transaction.PaddingBlock != 0 {
				t.Fatal(len(reply), &r)
			}
			if e = transaction.IgnoreSystemClock(dns.TsigVerify(reply, key.Secret, mac, false)); e != nil {
				t.Fatal(e)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		options NetworkOptions
		secret  string
		stamp   int64
		code    uint16
	}{
		{"no keys", NetworkOptions{}, key.Secret, now, dns.RcodeBadKey},
		{"bad MAC", options, memoryKeys(2)[0].Secret, now, dns.RcodeBadSig},
		{"clock skew", options, key.Secret, now - 301, dns.RcodeBadTime},
		{"removed key", options, key.Secret, now, dns.RcodeBadKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "removed key" {
				if e := handler.SetPolicy(transfer.Policy{}); e != nil {
					t.Fatal(e)
				}
			}
			q := question(zone.Origin(), dns.TypeA, true)
			q.SetTsig(key.Name, dns.HmacSHA256, 300, tc.stamp)
			raw, mac, e := dns.TsigGenerate(q, tc.secret, "", false)
			if e != nil {
				t.Fatal(e)
			}
			reply, e := server.AppendReplyWithOptions(t.Context(), nil, raw, Client{}, tc.options)
			var r dns.Msg
			if e != nil || r.Unpack(reply) != nil || r.Rcode != dns.RcodeNotAuth || len(r.Answer) != 0 || r.IsEdns0() == nil {
				t.Fatal(e, &r)
			}
			sig := r.IsTsig()
			if sig == nil || sig.Error != tc.code || sig.Hdr.Name != key.Name || sig.OrigId != q.Id || sig.TimeSigned != uint64(tc.stamp) {
				t.Fatal(&r)
			}
			if tc.code != dns.RcodeBadTime {
				if sig.MAC != "" || sig.MACSize != 0 {
					t.Fatal("unexpected error MAC")
				}
				return
			}
			if sig.OtherLen != 6 || sig.OtherData != fmt.Sprintf("%012x", now) {
				t.Fatal("wrong server time")
			}
			// The codec rejects NOTAUTH before verifying it. Recompute the
			// complete reply with the request MAC and compare the wire bytes.
			want, _, e := dns.TsigGenerate(&r, key.Secret, mac, false)
			if e != nil || !bytes.Equal(reply, want) {
				t.Fatal("bad error signature", e)
			}
		})
	}
}

func TestQueryTSIGPlacement(t *testing.T) {
	s, z, clock := fixtureServer(t, false)
	sig := new(dns.Msg).SetTsig(memoryKey, dns.HmacSHA256, 300, clock.Now().Unix()).IsTsig()
	opt := new(dns.Msg).SetEdns0(1232, false).IsEdns0()
	for _, extra := range [][]dns.RR{{sig, opt}, {sig, sig}} {
		q := question(z.Origin(), dns.TypeSOA, false)
		q.Extra = extra
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply, err := s.AppendReply(t.Context(), nil, raw, Client{})
		var m dns.Msg
		if err != nil || m.Unpack(reply) != nil || m.Rcode != dns.RcodeFormatError || m.IsTsig() != nil {
			t.Fatal(err, &m)
		}
	}
}

func TestQueryTSIGBudget(t *testing.T) {
	server, zone, clock := fixtureServer(t, false)
	key := memoryKeys(1)
	key[0].Name = zone.Origin()
	key[0].Algorithm = dns.HmacSHA512
	h, err := transfer.New(transfer.Config{Policy: transfer.Policy{Keys: key}})
	if err != nil {
		t.Fatal(err)
	}
	rr := &dns.TXT{Hdr: dns.RR_Header{Name: zone.Origin(), Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{strings.Repeat("a", 200), strings.Repeat("b", 200)}}
	owner := memoryOwner{server: server}
	if err = owner.publish(append(zone.Records(), rr)); err != nil {
		t.Fatal(err)
	}
	for _, size := range []uint16{0, 512, 1232} {
		q := question(zone.Origin(), dns.TypeTXT, false)
		if size != 0 {
			q.SetEdns0(size, false)
		}
		if r := server.Answer(t.Context(), q, Client{}); r.Len() > dns.MinMsgSize || len(r.Answer) != 1 {
			t.Fatal(r)
		}
		q.SetTsig(key[0].Name, key[0].Algorithm, 300, clock.Now().Unix())
		raw, mac, e := dns.TsigGenerate(q, key[0].Secret, "", false)
		if e != nil {
			t.Fatal(e)
		}
		reply, e := server.AppendReplyWithOptions(t.Context(), nil, raw, Client{}, NetworkOptions{Transfers: h})
		var r dns.Msg
		tc := size <= 512
		if e != nil || r.Unpack(reply) != nil || r.Truncated != tc || (len(r.Answer) == 0) != tc || len(reply) > transaction.Limit(q) {
			t.Fatal(e, len(reply), &r)
		}
		if e = transaction.IgnoreSystemClock(dns.TsigVerify(reply, key[0].Secret, mac, false)); e != nil {
			t.Fatal(e)
		}
	}
}
