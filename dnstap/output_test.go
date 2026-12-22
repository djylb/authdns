package dnstap

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/authdns"
	tap "github.com/dnstap/golang-dnstap"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
)

func TestFrame(t *testing.T) {
	o := New(1)
	s := authdns.New(authdns.Config{Wire: o})
	raw, err := new(dns.Msg).SetQuestion("example.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := s.AppendReply(t.Context(), nil, raw, authdns.Client{Address: netip.MustParseAddr("192.0.2.3"), Transport: authdns.DoQ})
	if err != nil {
		t.Fatal(err)
	}
	o.ObserveWire(time.Now(), netip.Addr{}, authdns.UDP, raw)
	if o.Dropped() != 1 {
		t.Fatal(o.Dropped())
	}
	var buf bytes.Buffer
	w, err := tap.NewWriter(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = write(w, <-o.queue); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := tap.NewReader(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 4096)
	n, err := r.ReadFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	var event tap.Dnstap
	if err = proto.Unmarshal(frame[:n], &event); err != nil {
		t.Fatal(err)
	}
	if event.GetMessage().GetSocketProtocol() != 7 || !bytes.Equal(event.GetMessage().GetResponseMessage(), reply) {
		t.Fatal(event.String())
	}
}
