package authdns

import (
	"context"
	"testing"

	"github.com/miekg/dns"
)

func TestExtendedDNSErrors(t *testing.T) {
	server, zone, clock := fixtureServer(t, false)
	unavailable := New(Config{Clock: clock, DisableLimits: true, Capture: func(context.Context, Query) (any, error) {
		return nil, ErrUnavailable
	}})
	dynamic, err := Compile(ZoneConfig{Origin: zone.origin, Records: zone.Records(), Dynamic: []DynamicRRSet{{Name: "www", Type: dns.TypeA, Resolver: ResolverFunc(func(context.Context, Query) (DynamicAnswer, error) {
		t.Fatal("resolver called")
		return DynamicAnswer{}, nil
	})}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := unavailable.Publish(dynamic); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		server   *Server
		qname    string
		opcode   int
		rcode    int
		infoCode uint16
	}{
		{"outside authority", server, "other.test.", dns.OpcodeQuery, dns.RcodeRefused, dns.ExtendedErrorCodeNotAuthoritative},
		{"unsupported opcode", server, "www.example.test.", dns.OpcodeStatus, dns.RcodeNotImplemented, dns.ExtendedErrorCodeNotSupported},
		{"capture unavailable", unavailable, "alias.example.test.", dns.OpcodeQuery, dns.RcodeServerFailure, dns.ExtendedErrorCodeNotReady},
		{"negative answer", server, "missing.example.test.", dns.OpcodeQuery, dns.RcodeNameError, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, edns := range []bool{false, true} {
				request := question(tt.qname, dns.TypeA, edns)
				request.Opcode = tt.opcode
				if edns {
					request.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeOther, ExtraText: "client supplied"}}
				}
				raw, err := request.Pack()
				if err != nil {
					t.Fatal(err)
				}
				raw, err = tt.server.AppendReply(t.Context(), nil, raw, Client{})
				if err != nil {
					t.Fatal(err)
				}
				var received dns.Msg
				if err = received.Unpack(raw); err != nil {
					t.Fatal(err)
				}
				if received.Rcode != tt.rcode {
					t.Fatalf("got RCODE %d, want %d", received.Rcode, tt.rcode)
				}
				option := received.IsEdns0()
				if !edns {
					if option != nil {
						t.Fatalf("unexpected OPT without EDNS: %v", option)
					}
					continue
				}
				if option == nil {
					t.Fatal("missing OPT")
				}
				if tt.infoCode == 0 {
					if len(option.Option) != 0 {
						t.Fatalf("unexpected options: %v", option.Option)
					}
					continue
				}
				if len(option.Option) != 1 {
					t.Fatalf("expected one option: %v", option.Option)
				}
				ede, ok := option.Option[0].(*dns.EDNS0_EDE)
				if !ok || ede.InfoCode != tt.infoCode || ede.ExtraText != "" {
					t.Fatalf("unexpected EDE: %v", option.Option[0])
				}
			}
		})
	}
}
