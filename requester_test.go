package authdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/authdns/transfer"
	"github.com/djylb/authdns/tsig"
	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

// A signed update takes effect and is read back with the same key; a refusal
// and a wrong key are told apart.
func TestRequester(t *testing.T) {
	owner := &memoryOwner{server: New(Config{})}
	if err := owner.publish(fixtureRecords(t)); err != nil {
		t.Fatal(err)
	}
	keys := memoryKeys(1)
	authorize, err := AuthorizeRules(UpdateRule{Prefix: netip.MustParsePrefix("127.0.0.1/32"), KeyName: memoryKey, Origin: "example.test.", Owner: "dyn.example.test.", Below: true})
	if err != nil {
		t.Fatal(err)
	}
	updates, err := NewUpdateHandler(UpdateConfig{Policy: UpdatePolicy{Keys: keys, Authorize: authorize}, Commit: owner.commit})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- owner.server.Serve(ctx, nil, tcp, NetworkOptions{Updates: updates}) }()
	defer func() {
		cancel()
		if serveErr := <-done; serveErr != nil && !errors.Is(serveErr, context.Canceled) {
			t.Error(serveErr)
		}
	}()

	target := transfer.Target{Address: netip.MustParseAddrPort(tcp.Addr().String()), KeyName: memoryKey}
	requester := func(keys []tsig.Key) *transfer.Requester {
		r, newErr := transfer.NewRequester(transfer.RequesterOptions{Keys: keys})
		if newErr != nil {
			t.Fatal(newErr)
		}
		return r
	}
	insert := func(name string) *dns.Msg {
		m := new(dns.Msg).SetUpdate("example.test.")
		rr, parseErr := dns.NewRR(name + " 60 IN A 192.0.2.77")
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		m.Insert([]dns.RR{rr})
		return m
	}
	r := requester(keys)
	if _, err = r.Exchange(ctx, insert("a.dyn.example.test."), target); err != nil {
		t.Fatal(err)
	}
	plain := transfer.Target{Address: target.Address, Unsigned: true}
	reply, err := r.Exchange(ctx, new(dns.Msg).SetQuestion("a.dyn.example.test.", dns.TypeA), plain)
	if err != nil || len(reply.Answer) != 1 || reply.Answer[0].(*dns.A).A.String() != "192.0.2.77" {
		t.Fatalf("%v %v", reply, err)
	}
	if reply, err = r.Exchange(ctx, insert("www.example.test."), target); !errors.Is(err, transfer.RcodeError(dns.RcodeRefused)) || reply == nil {
		t.Fatalf("a name outside the rule: %v %v", reply, err)
	}
	if _, err = requester(memoryKeys(2)).Exchange(ctx, insert("b.dyn.example.test."), target); !errors.Is(err, transfer.ErrAuthentication) {
		t.Fatalf("a wrong key: %v", err)
	}
}

// An answer that never comes ends with the timeout of the requester's clock.
func TestRequesterTimeout(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	clock := timeshim.NewFake(time.Unix(1_800_000_000, 0))
	r, err := transfer.NewRequester(transfer.RequesterOptions{Clock: clock, Dial: func(context.Context, string, string) (net.Conn, error) { return client, nil }})
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, readErr := (&dns.Conn{Conn: server}).ReadMsg()
		read <- readErr
		clock.Advance(5 * time.Second)
	}()
	_, err = r.Exchange(t.Context(), new(dns.Msg).SetQuestion("example.test.", dns.TypeSOA), transfer.Target{Address: netip.MustParseAddrPort("192.0.2.1:53"), Unsigned: true})
	if readErr := <-read; readErr != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v %v", readErr, err)
	}
}
