package delegation

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func testPlan(t *testing.T, signed bool) Plan {
	t.Helper()
	serial := uint32(42)
	plan := Plan{Origin: "example.test.", Parent: "test.", NameServers: []string{"ns1.example.test."}, SOASerial: &serial, Authorities: []Endpoint{{Name: "ns1.example.test.", Address: netip.MustParseAddrPort("192.0.2.53:53")}}, Parents: []Endpoint{{Name: "ns.test.", Address: netip.MustParseAddrPort("198.51.100.53:53")}}}
	if signed {
		public, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
		if err != nil {
			t.Fatal(err)
		}
		key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: plan.Origin, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300}, Flags: 257, Protocol: 3, Algorithm: dns.ED25519, PublicKey: base64.StdEncoding.EncodeToString(public)}
		plan.DNSKEY = []*dns.DNSKEY{key}
		plan.DS = []*dns.DS{key.ToDS(dns.SHA256)}
	}
	return plan
}

func childSOA() *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns1.example.test.", Mbox: "hostmaster.example.test.", Serial: 42, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 30}
}

func parentSOA() *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.test.", Mbox: "hostmaster.test.", Serial: 11, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 30}
}

func answer(plan Plan, endpoint netip.AddrPort, query *dns.Msg) *dns.Msg {
	message := new(dns.Msg)
	message.SetReply(query)
	message.Authoritative = true
	parent := endpoint == plan.Parents[0].Address
	switch query.Question[0].Qtype {
	case dns.TypeSOA:
		if parent {
			message.Answer = []dns.RR{parentSOA()}
		} else {
			message.Answer = []dns.RR{childSOA()}
		}
	case dns.TypeNS:
		ns := &dns.NS{Hdr: dns.RR_Header{Name: plan.Origin, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300}, Ns: plan.NameServers[0]}
		if parent {
			message.Authoritative = false
			message.Ns = []dns.RR{ns}
			message.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: plan.NameServers[0], Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 53)}}
		} else {
			message.Answer = []dns.RR{ns}
		}
	case dns.TypeDNSKEY:
		for _, key := range plan.DNSKEY {
			message.Answer = append(message.Answer, dns.Copy(key))
		}
		if len(message.Answer) == 0 {
			message.Ns = []dns.RR{childSOA()}
		}
	case dns.TypeDS:
		for _, ds := range plan.DS {
			message.Answer = append(message.Answer, dns.Copy(ds))
		}
		if len(message.Answer) == 0 {
			message.Ns = []dns.RR{parentSOA()}
		}
	default:
	}
	return message
}

func TestConsistentSignedAndUnsigned(t *testing.T) {
	for _, signed := range []bool{false, true} {
		plan := testPlan(t, signed)
		clock := timeshim.NewFake(time.Unix(1700000000, 0))
		calls := 0
		checker, err := New(Options{Clock: clock, Exchanger: ExchangeFunc(func(ctx context.Context, network string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
			calls++
			if opt := query.IsEdns0(); ctx.Err() != nil || query.RecursionDesired || opt == nil || !opt.Do() || network != "udp" && network != "tcp" {
				return nil, errors.New("incorrect direct query")
			}
			return answer(plan, endpoint, query), nil
		})})
		if err != nil {
			t.Fatal(err)
		}
		report, err := checker.Check(t.Context(), plan)
		if err != nil || !report.Consistent || !report.CandidatesConsistent || !report.ParentConsistent || !report.Complete || calls != 12 {
			t.Fatalf("signed=%v calls=%d err=%v report=%+v", signed, calls, err, report)
		}
		wantDS := Absent
		if signed {
			wantDS = Matched
		}
		if report.ParentDS != wantDS || !report.CheckedAt.Equal(clock.Now()) {
			t.Fatal("incorrect DS or check timestamp")
		}
	}
}

func TestTruncatedUDPUsesIndependentTCPObservation(t *testing.T) {
	plan := testPlan(t, true)
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, network string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
		message := answer(plan, endpoint, query)
		if network == "udp" && query.Question[0].Qtype == dns.TypeDNSKEY {
			message.Truncated, message.Answer = true, nil
		}
		return message, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	report, err := checker.Check(t.Context(), plan)
	if err != nil || !report.Consistent || report.Observations[2].State != Truncated {
		t.Fatalf("report=%+v error=%v", report, err)
	}
}

func TestUnknownParentAndBadEvidence(t *testing.T) {
	tests := []struct {
		name   string
		change func(*dns.Msg, *dns.Msg, bool)
		wantDS State
	}{
		{name: "empty DS is not absence", wantDS: Unknown, change: func(request, response *dns.Msg, parent bool) {
			if parent && request.Question[0].Qtype == dns.TypeDS {
				response.Answer, response.Ns = nil, nil
			}
		}},
		{name: "child apex answer is not parent referral", wantDS: Matched, change: func(request, response *dns.Msg, parent bool) {
			if parent && request.Question[0].Qtype == dns.TypeNS {
				response.Answer, response.Ns, response.Authoritative = response.Ns, nil, true
			}
		}},
		{name: "wrong identity", wantDS: Unknown, change: func(request, response *dns.Msg, parent bool) {
			if parent && request.Question[0].Qtype == dns.TypeDS {
				response.Id++
			}
		}},
		{name: "DS mismatch ignores AD", wantDS: Mismatch, change: func(request, response *dns.Msg, parent bool) {
			response.AuthenticatedData = true
			if parent && request.Question[0].Qtype == dns.TypeDS {
				response.Answer[0].(*dns.DS).Digest = "0000000000000000000000000000000000000000000000000000000000000000"
			}
		}},
		{name: "missing expected glue", wantDS: Matched, change: func(request, response *dns.Msg, parent bool) {
			if parent && request.Question[0].Qtype == dns.TypeNS {
				response.Extra = nil
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := testPlan(t, true)
			checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
				message := answer(plan, endpoint, query)
				tt.change(query, message, endpoint == plan.Parents[0].Address)
				return message, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			report, err := checker.Check(t.Context(), plan)
			if err != nil || report.Consistent || report.ParentConsistent || report.ParentDS != tt.wantDS || len(report.Findings) == 0 {
				t.Fatalf("report=%+v error=%v", report, err)
			}
		})
	}
}

func TestNoParentEndpointsIsInconclusive(t *testing.T) {
	fixture := testPlan(t, false)
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
		return answer(fixture, endpoint, query), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	plan := fixture
	plan.Parents = nil
	report, err := checker.Check(t.Context(), plan)
	if err != nil || report.Consistent || !report.CandidatesConsistent || report.ParentDS != Unknown || report.Complete {
		t.Fatalf("report=%+v error=%v", report, err)
	}
}

func TestDeadlineUsesInjectedClock(t *testing.T) {
	plan := testPlan(t, false)
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	calls := 0
	checker, err := New(Options{Clock: clock, Exchanger: ExchangeFunc(func(ctx context.Context, _ string, _ netip.AddrPort, _ *dns.Msg) (*dns.Msg, error) {
		calls++
		clock.Advance(30 * time.Second)
		return nil, ctx.Err()
	})})
	if err != nil {
		t.Fatal(err)
	}
	report, err := checker.Check(t.Context(), plan)
	if !errors.Is(err, context.DeadlineExceeded) || calls != 1 || report.Complete || report.Consistent || len(report.Observations) != 12 {
		t.Fatalf("calls=%d report=%+v error=%v", calls, report, err)
	}
}

func TestCandidateDNSKEYMustMatchObservedParentDS(t *testing.T) {
	fixture := testPlan(t, true)
	plan := fixture
	plan.DNSKEY, plan.DS = nil, nil
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
		message := answer(fixture, endpoint, query)
		if query.Question[0].Qtype == dns.TypeDNSKEY {
			message.Answer, message.Ns = nil, []dns.RR{childSOA()}
		}
		return message, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	report, err := checker.Check(t.Context(), plan)
	if err != nil || report.Consistent || report.ParentDS != Mismatch {
		t.Fatalf("report=%+v error=%v", report, err)
	}
}

func TestConcurrentChecks(t *testing.T) {
	plan := testPlan(t, true)
	var calls atomic.Int64
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		return answer(plan, endpoint, query), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			report, checkErr := checker.Check(t.Context(), plan)
			if checkErr != nil || !report.Consistent {
				t.Error("concurrent check failed", checkErr)
			}
		})
	}
	group.Wait()
	if calls.Load() != 48 {
		t.Fatal("unexpected check count")
	}
}

func TestConfigurationBounds(t *testing.T) {
	if _, err := New(Options{}); !errors.Is(err, ErrConfig) {
		t.Fatal("missing exchanger")
	}
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), MaxEndpoints: 1, Exchanger: ExchangeFunc(func(context.Context, string, netip.AddrPort, *dns.Msg) (*dns.Msg, error) {
		t.Fatal("invalid plan reached transport")
		return nil, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = checker.Check(t.Context(), testPlan(t, false)); !errors.Is(err, ErrConfig) {
		t.Fatal("endpoint bound")
	}
}

func TestCallbackRecordBoundaries(t *testing.T) {
	var absent *dns.DS
	cases := []struct {
		name   string
		record dns.RR
	}{
		{name: "missing"},
		{name: "typed nil", record: absent},
		{name: "inconsistent concrete type", record: &dns.NS{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeDS, Class: dns.ClassINET}, Ns: "ns1.example.test."}},
		{name: "empty address", record: &dns.A{Hdr: dns.RR_Header{Name: "ns1.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			plan := testPlan(t, false)
			checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
				message := answer(plan, endpoint, query)
				message.Extra = append(message.Extra, test.record)
				return message, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			report, err := checker.Check(t.Context(), plan)
			if err != nil || report.Complete || report.Consistent || report.ParentDS != Unknown {
				t.Fatalf("record validation: report=%+v err=%v", report, err)
			}
			for _, observation := range report.Observations {
				if observation.State != Unknown || observation.Reason != "response_limit_or_invalid_record" {
					t.Fatalf("invalid callback record was accepted: %+v", observation)
				}
			}
		})
	}
}

func TestCanonicalPlanAndObservedNames(t *testing.T) {
	fixture, plan := testPlan(t, true), testPlan(t, true)
	plan.Origin, plan.Parent = `\069XAMPLE.TEST`, `\116est`
	plan.NameServers[0], plan.Authorities[0].Name = `n\1151.example.test.`, `ns1.\101xample.test.`
	plan.Parents[0].Name = `ns.\116est.`
	plan.DNSKEY[0].Hdr.Name, plan.DS[0].Hdr.Name = `\101xample.test.`, `example.\116est.`
	var firstResponse *dns.Msg
	checker, err := New(Options{Clock: timeshim.NewFake(time.Unix(1700000000, 0)), Exchanger: ExchangeFunc(func(_ context.Context, _ string, endpoint netip.AddrPort, query *dns.Msg) (*dns.Msg, error) {
		message := answer(fixture, endpoint, query)
		message.Question[0].Name = strings.ReplaceAll(message.Question[0].Name, "test", `\116est`)
		for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
			for _, rr := range section {
				rr.Header().Name = strings.ReplaceAll(rr.Header().Name, "example", `\101xample`)
				switch record := rr.(type) {
				case *dns.NS:
					record.Ns = strings.ReplaceAll(record.Ns, "ns1", `n\1151`)
				case *dns.SOA:
					record.Ns = strings.ReplaceAll(record.Ns, "ns", `\110s`)
					record.Mbox = strings.ReplaceAll(record.Mbox, "hostmaster", `\104ostmaster`)
				default:
				}
			}
		}
		if firstResponse == nil {
			firstResponse = message
		}
		return message, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	report, err := checker.Check(t.Context(), plan)
	if err != nil || !report.Consistent || report.ParentDS != Matched || report.Origin != "example.test." {
		t.Fatalf("equivalent presentation names: report=%+v err=%v", report, err)
	}
	if plan.Origin != `\069XAMPLE.TEST` || firstResponse.Answer[0].Header().Name != `\101xample.test.` {
		t.Fatal("normalization changed caller-owned data")
	}
}
