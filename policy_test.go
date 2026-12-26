package authdns

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCookieVector(t *testing.T) {
	secret, err := hex.DecodeString("e5e973e5a6b2a43f48e7dc849e37bfcf")
	if err != nil {
		t.Fatal(err)
	}
	jar := new(CookieJar)
	jar.Rotate([16]byte(secret))
	addr := netip.MustParseAddr("198.51.100.100")
	now := time.Unix(1559731985, 0)
	const want = "2464c4abcf10c957010000005cf79f111f8130c3eee29480"
	check := func(value string, when time.Time, ip netip.Addr, code int) string {
		e := extensions{cookie: &dns.EDNS0_COOKIE{Cookie: value}}
		if got := e.cookieReply(jar, Client{Address: ip}, when); got != code {
			t.Fatalf("%d, want %d", got, code)
		}
		if e.cookie == nil {
			return ""
		}
		return e.cookie.Cookie
	}
	if got := check(want[:16], now, addr, 0); got != want {
		t.Fatalf("RFC 9018 A.1: %s", got)
	}
	check(want[:22], now, addr, dns.RcodeFormatError)
	check(want, now, addr.Next(), dns.RcodeBadCookie)
	check(want, now.Add(3601*time.Second), addr, dns.RcodeBadCookie)
	jar.Rotate([16]byte{1}, [16]byte(secret))
	check(want, now, addr, 0)
	jar.Rotate([16]byte{1})
	check(want, now, addr, dns.RcodeBadCookie)
	_, zone, clock := fixtureServer(t, false)
	s := New(Config{Cookies: jar, Clock: clock})
	if err = s.Publish(zone); err != nil {
		t.Fatal(err)
	}
	q := question("www.example.test.", dns.TypeA, true)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: want}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := s.AppendReply(t.Context(), nil, wire, Client{Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	if err = msg.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	if opt := msg.IsEdns0(); msg.Rcode != dns.RcodeBadCookie || len(msg.Answer) != 0 || opt == nil || len(opt.Option) != 1 {
		t.Fatal(msg)
	}
}

func TestResponseGrouping(t *testing.T) {
	_, zone, clock := fixtureServer(t, false)
	s := New(Config{Clock: clock, RRL: RRL{Entries: 2, Responses: 1, Slip: 2}})
	if err := s.Publish(zone); err != nil {
		t.Fatal(err)
	}
	check := func(name string, drop, tc bool) {
		q := question(name+".example.test.", dns.TypeA, false)
		packet, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		reply, err := s.AppendReply(t.Context(), nil, packet, Client{Address: netip.MustParseAddr("192.0.2.5")})
		if drop {
			if !errors.Is(err, ErrLimited) {
				t.Fatal(name, err)
			}
			return
		}
		m := new(dns.Msg)
		if err != nil || m.Unpack(reply) != nil || m.Truncated != tc {
			t.Fatal(name, m, err)
		}
	}
	check("x.wild", false, false)
	check("y.wild", true, false)
	check("z.wild", false, true)
	check("absent", false, false)
	check("missing", true, false)
	check("www", false, false)
	clock.Advance(time.Second)
	check("www", false, false)
	if s.Stats().Limited != (LimitStats{Responses: 3, Truncated: 1}) || s.Stats().Truncated != 1 {
		t.Fatal(s.Stats())
	}
}
