package transfer

import (
	"errors"
	"testing"
	"time"

	"github.com/djylb/timeshim"
	"github.com/miekg/dns"
)

func TestStoreTransferSignatureWindow(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	start := uint32(clock.Now().Unix()) + 1
	records := append(testRecords(t, 1, 0), &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeSOA, SignerName: "example.test.", Inception: start, Expiration: start + 1,
	})
	image, err := NewSnapshot("example.test.", records)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(StoreOptions{})
	if err = store.Publish(image); err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{Store: store, Policy: testPolicy(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{dns.RcodeServerFailure, dns.RcodeSuccess, dns.RcodeServerFailure} {
		for _, kind := range []uint16{dns.TypeAXFR, dns.TypeIXFR} {
			_, raw := signedRequest(t, kind, 1, clock.Now())
			if got := collect(t, h, raw, testPeer())[0]; got.Rcode != want {
				t.Fatal(clock.Now(), kind, got)
			}
		}
		clock.Advance(time.Second)
	}
}

func TestTransferStopsAtSignatureExpiry(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1700000000, 0))
	start := uint32(clock.Now().Unix())
	records := append(testRecords(t, 1, 150), &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeSOA, SignerName: "example.test.", Inception: start, Expiration: start + 1,
	})
	image, err := NewSnapshot("example.test.", records)
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(StoreOptions{})
	if err = store.Publish(image); err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{Store: store, Policy: testPolicy(), Clock: clock, Limits: Limits{MessageBytes: 2048}})
	if err != nil {
		t.Fatal(err)
	}
	_, raw := signedRequest(t, dns.TypeAXFR, 0, clock.Now())
	frames := 0
	err = h.Stream(t.Context(), raw, testPeer(), func([]byte) error {
		frames++
		clock.Advance(time.Second)
		return nil
	})
	if !errors.Is(err, ErrSnapshot) || frames != 1 {
		t.Fatal(err, frames)
	}
}
