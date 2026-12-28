package authdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/transfer"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

const clientCookie = "0102030405060708"

func withCookie(m *dns.Msg, value string) *dns.Msg {
	m.SetEdns0(1232, true)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: value}}
	return m
}

func replyCookie(t *testing.T, m *dns.Msg) string {
	t.Helper()
	if opt := m.IsEdns0(); opt != nil && opt.Do() {
		for _, v := range opt.Option {
			if c, ok := v.(*dns.EDNS0_COOKIE); ok && len(c.Cookie) == 48 && c.Cookie[:16] == clientCookie {
				return c.Cookie
			}
		}
	}
	t.Fatalf("missing cookie in %v", m)
	return ""
}

func TestServiceSectionsAndCookies(t *testing.T) {
	for _, tr := range []Transport{UDP, TCP} {
		t.Run(tr.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clock := timeshim.NewFake(time.Now())
				jar := new(CookieJar)
				jar.Rotate([16]byte{1})
				server := New(Config{Clock: clock, Cookies: jar})
				records := fixtureRecords(t)
				origin := records[0].Header().Name
				keys := memoryKeys(1)
				peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.8:53000"))
				updates := make(chan UpdateRequest, 1)
				notices := make(chan transfer.Notice, 1)
				update, err := NewUpdateHandler(UpdateConfig{Clock: clock, Policy: UpdatePolicy{Keys: keys, Authorize: func(context.Context, UpdateRequest) error { return nil }}, Commit: func(_ context.Context, r UpdateRequest) error {
					updates <- r
					return nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				policy := transfer.Policy{Keys: keys, Peers: []transfer.Peer{{Prefix: netip.PrefixFrom(peer.AddrPort().Addr(), 32), KeyName: memoryKey, Zones: []string{origin}}}}
				handler, err := transfer.New(transfer.Config{Clock: clock, Policy: policy, OnNotify: func(_ context.Context, n transfer.Notice) error { notices <- n; return nil }})
				if err != nil {
					t.Fatal(err)
				}
				udp, tcp := newMemoryPacketConn(), newMemoryListener()
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan error, 1)
				go func() { done <- server.Serve(ctx, udp, tcp, NetworkOptions{Updates: update, Transfers: handler}) }()
				defer func() {
					cancel()
					if e := <-done; !errors.Is(e, context.Canceled) {
						t.Error(e)
					}
				}()
				client, backend := net.Pipe()
				defer func() {
					if e := client.Close(); e != nil {
						t.Error(e)
					}
				}()
				tcp.in <- addressedConn{Conn: backend}
				conn := &dns.Conn{Conn: client}
				send := func(m *dns.Msg, want int) *dns.Msg {
					t.Helper()
					m.SetTsig(memoryKey, dns.HmacSHA256, 300, clock.Now().Unix())
					wire, mac, e := dns.TsigGenerate(m, keys[0].Secret, "", false)
					if e != nil {
						t.Fatal(e)
					}
					var reply []byte
					if tr == UDP {
						udp.in <- datagram{data: wire, peer: peer}
						reply = (<-udp.out).data
					} else {
						if _, e = conn.Write(wire); e != nil {
							t.Fatal(e)
						}
						if reply, e = conn.ReadMsgHeader(nil); e != nil {
							t.Fatal(e)
						}
					}
					var r dns.Msg
					if e = r.Unpack(reply); e != nil || r.Rcode != want {
						t.Fatal(e, &r)
					}
					if want == dns.RcodeNotAuth {
						if sig := r.IsTsig(); sig == nil || sig.Error != dns.RcodeBadKey || sig.MAC != "" {
							t.Fatal(&r)
						}
					} else if e = dns.TsigVerify(reply, keys[0].Secret, mac, false); e != nil {
						t.Fatal(e)
					}
					return &r
				}
				zone, err := Compile(ZoneConfig{Origin: origin, Records: records})
				if err != nil {
					t.Fatal(err)
				}
				if err = server.Publish(zone); err != nil {
					t.Fatal(err)
				}
				for _, kind := range []uint16{dns.TypeSOA, dns.TypeA} {
					r := send(withCookie(question(origin, kind, false), clientCookie), 0)
					replyCookie(t, r)
					if !r.Authoritative || len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != kind {
						t.Fatal(r)
					}
				}
				ordinary := records[1:4]
				for _, test := range []struct {
					name      string
					ns, extra []dns.RR
				}{
					{"plain NOTIFY", nil, nil},
					{"NOTIFY with authority", ordinary, nil},
					{"NOTIFY with additional", nil, ordinary},
				} {
					t.Log(test.name)
					m := withCookie(new(dns.Msg).SetNotify(origin), clientCookie)
					m.Ns = test.ns
					m.Extra = append(m.Extra, test.extra...)
					replyCookie(t, send(m, 0))
					if len(notices) != 1 || (<-notices).Serial != 0 {
						t.Fatal(test.name)
					}
				}
				var valid string
				for _, test := range []struct {
					name     string
					extra    []dns.RR
					verified bool
				}{
					{"plain UPDATE", nil, false},
					{"UPDATE with additional", ordinary, false},
					{"UPDATE with valid cookie", nil, true},
				} {
					t.Log(test.name)
					m := new(dns.Msg).SetUpdate(origin)
					m.Extra = append(m.Extra, test.extra...)
					value := clientCookie
					if test.verified {
						value = valid
					}
					valid = replyCookie(t, send(withCookie(m, value), 0))
					if len(updates) != 1 {
						t.Fatal(test.name)
					}
					r := <-updates
					if r.Client.Verified != (tr == TCP || test.verified) || len(r.Changes)+len(r.Prerequisites) != 0 {
						t.Fatal(r)
					}
				}
				// Both an authenticated application error and an authentication
				// failure carry the listener's cookie.
				missing := withCookie(new(dns.Msg).SetAxfr(origin), valid)
				replyCookie(t, send(missing, dns.RcodeServerFailure))
				unknown := withCookie(new(dns.Msg).SetUpdate(origin), valid)
				if err = update.SetPolicy(UpdatePolicy{}); err != nil {
					t.Fatal(err)
				}
				replyCookie(t, send(unknown, dns.RcodeNotAuth))
				if err = update.SetPolicy(UpdatePolicy{Keys: keys, Authorize: func(context.Context, UpdateRequest) error { return nil }}); err != nil {
					t.Fatal(err)
				}
				m := withCookie(new(dns.Msg).SetNotify(origin), valid)
				m.SetEdns0(1232, false)
				send(m, dns.RcodeFormatError)
				bad := withCookie(new(dns.Msg).SetUpdate(origin), clientCookie+clientCookie)
				if tr == UDP {
					replyCookie(t, send(bad, dns.RcodeBadCookie))
				} else {
					replyCookie(t, send(bad, 0))
					if len(updates) != 1 || !(<-updates).Client.Verified {
						t.Fatal("stream proof")
					}
				}
				send(withCookie(new(dns.Msg).SetUpdate(origin), "0102"), dns.RcodeFormatError)
				// A transfer key takes precedence over a local update key
				// of the same name. Removing it exposes the update policy.
				if err = update.SetPolicy(UpdatePolicy{Keys: memoryKeys(2)}); err != nil {
					t.Fatal(err)
				}
				send(question(origin, dns.TypeSOA, false), 0)
				if err = handler.SetPolicy(transfer.Policy{}); err != nil {
					t.Fatal(err)
				}
				if err = update.SetPolicy(UpdatePolicy{Keys: keys}); err != nil {
					t.Fatal(err)
				}
				send(question(origin, dns.TypeSOA, false), 0)
				if len(updates)+len(notices) != 0 {
					t.Fatal("unexpected service callback")
				}
			})
		})
	}
}

func TestServiceCookieSignatures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := timeshim.NewFake(time.Now())
		jar := new(CookieJar)
		jar.Rotate([16]byte{2})
		s := New(Config{Clock: clock, Cookies: jar})
		records := fixtureRecords(t)
		origin := records[0].Header().Name
		store := transfer.NewStore(transfer.StoreOptions{})
		snap, err := transfer.NewSnapshot(origin, records)
		if err != nil {
			t.Fatal(err)
		}
		if err = store.Publish(snap); err != nil {
			t.Fatal(err)
		}
		keys := memoryKeys(1)
		client := Client{Transport: DoQ, Address: netip.IPv6Loopback()}
		h, err := transfer.New(transfer.Config{Clock: clock, Store: store, Policy: transfer.Policy{Keys: keys, Peers: []transfer.Peer{{Prefix: netip.MustParsePrefix("::1/128"), KeyName: memoryKey, Zones: []string{origin}}}}, Limits: transfer.Limits{MessageBytes: 468}})
		if err != nil {
			t.Fatal(err)
		}
		q := withCookie(new(dns.Msg).SetAxfr(origin), clientCookie)
		q.Id = 0
		request, mac, err := dns.TsigGenerate(q.SetTsig(memoryKey, dns.HmacSHA256, 300, clock.Now().Unix()), keys[0].Secret, "", false)
		if err != nil {
			t.Fatal(err)
		}
		frames := 0
		_, err = s.ServeStreamService(t.Context(), request, client, NetworkOptions{Transfers: h}, func(packet []byte) error {
			var m dns.Msg
			if e := m.Unpack(packet); e != nil || len(packet)%468 != 0 || m.Rcode != 0 {
				t.Fatal(e, &m)
			}
			replyCookie(t, &m)
			if e := dns.TsigVerify(packet, keys[0].Secret, mac, frames != 0); e != nil {
				return e
			}
			mac = m.IsTsig().MAC
			frames++
			return nil
		})
		if err != nil || frames < 2 {
			t.Fatal(err, frames)
		}
		key, err := dnssec.Generate(origin, dns.ED25519, 60)
		if err != nil {
			t.Fatal(err)
		}
		k := SIG0Key{Key: dns.KEY{DNSKEY: key.DNSKEY}, Private: key.Private}
		k.Key.Hdr.Rrtype = dns.TypeKEY
		update, err := NewUpdateHandler(UpdateConfig{Clock: clock, Policy: UpdatePolicy{PublicKeys: []dns.KEY{k.Key}, ResponseKey: &k, Authorize: func(context.Context, UpdateRequest) error { return nil }}, Commit: func(context.Context, UpdateRequest) error { return UpdateError(dns.RcodeRefused) }})
		if err != nil {
			t.Fatal(err)
		}
		m := withCookie(new(dns.Msg).SetUpdate(origin), clientCookie)
		m.Extra = append(m.Extra, records[1:4]...)
		request, err = k.sign(nil, m, dns.MaxMsgSize, clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		client.Transport = DoT
		var signed []byte
		handled, err := s.ServeStreamService(t.Context(), request, client, NetworkOptions{Updates: update}, func(packet []byte) error {
			var r dns.Msg
			if e := r.Unpack(packet); e != nil || r.Rcode != dns.RcodeRefused {
				t.Fatal(e, &r)
			}
			replyCookie(t, &r)
			if !sig0Verifies(r.Extra[len(r.Extra)-1].(*dns.SIG), &k.Key, request, packet, clock.Now()) {
				t.Fatal("invalid response signature")
			}
			signed = slices.Clone(packet)
			return nil
		})
		if err != nil || !handled || len(signed) == 0 {
			t.Fatal(err)
		}
		jar.Rotate([16]byte{3})
		relay := updateFunc(func(context.Context, []byte, Client) ([]byte, error) { return slices.Clone(signed), nil })
		handled, err = s.ServeStreamService(t.Context(), request, client, NetworkOptions{Updates: relay}, func(packet []byte) error {
			if !slices.Equal(signed, packet) {
				t.Fatal("changed forwarded response")
			}
			return nil
		})
		if err != nil || !handled {
			t.Fatal(err)
		}
	})
}

func TestTransferReservation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits Limits
		want   LimitStats
	}{
		{"total", Limits{Services: 2, ServicesPerPrefix: -1}, LimitStats{Services: 1}},
		{"prefix", Limits{Services: -1, ServicesPerPrefix: 2}, LimitStats{ServicesPerPrefix: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(Config{Limits: tc.limits})
			client := Client{Transport: DoQ, Address: netip.IPv6Loopback()}
			const origin = "example.test."
			h, err := transfer.New(transfer.Config{Policy: transfer.Policy{Peers: []transfer.Peer{{SourceOnly: true, Prefix: netip.MustParsePrefix("::1/128"), Zones: []string{origin}}}}, OnNotify: func(context.Context, transfer.Notice) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			opts := NetworkOptions{Transfers: h, Updates: updateFunc(func(_ context.Context, packet []byte, _ Client) ([]byte, error) { return packet, nil })}
			serve := func(m *dns.Msg, send func([]byte) error) error {
				t.Helper()
				packet, e := m.Pack()
				if e != nil {
					t.Fatal(e)
				}
				handled, e := s.ServeStreamService(t.Context(), packet, client, opts, send)
				if !handled {
					t.Fatal("not dispatched", e)
				}
				return e
			}
			axfr := new(dns.Msg).SetAxfr(origin)
			sent := 0
			count := func([]byte) error { sent++; return nil }
			err = serve(axfr, func([]byte) error {
				// The first transfer still holds its slot during the write.
				if e := serve(axfr, count); !errors.Is(e, ErrLimited) || s.Stats().Limited != tc.want {
					t.Fatal(e, s.Stats().Limited)
				}
				if e := serve(new(dns.Msg).SetNotify(origin), count); e != nil {
					return e
				}
				if e := serve(new(dns.Msg).SetUpdate(origin), count); e != nil {
					return e
				}
				limits := tc.limits
				limits.ReservedServices, limits.ReservedServicesPerPrefix = -1, -1
				s.SetLimits(limits)
				return serve(axfr, count)
			})
			if err != nil || sent != 3 || len(s.services.prefixes) != 0 {
				t.Fatal(err, sent)
			}
			s.SetLimits(Limits{Services: 3, ReservedServices: 3})
			if err = serve(axfr, count); !errors.Is(err, ErrLimited) {
				t.Fatal(err)
			}
			s.SetLimits(Limits{ServicesPerPrefix: 3, ReservedServicesPerPrefix: 3})
			if err = serve(axfr, count); !errors.Is(err, ErrLimited) {
				t.Fatal(err)
			}
		})
	}
}
