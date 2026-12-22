package benchcmp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	v2 "codeberg.org/miekg/dns"
	v1 "github.com/miekg/dns"
)

type fixture struct {
	query       []byte
	framedQuery []byte
	v1Answers   []v1.RR
	v2Answers   []v2.RR
}

func makeFixture(tb testing.TB, name string) fixture {
	tb.Helper()
	request := new(v1.Msg)
	request.SetQuestion(name, v1.TypeA)
	request.Id = 0x1234
	packet, err := request.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	framed := make([]byte, len(packet)+v2.MsgPrefixSize)
	if len(packet) > 65535 {
		tb.Fatal("query exceeds the DNS message length limit")
		return fixture{}
	}
	binary.BigEndian.PutUint16(framed, uint16(len(packet)&0xffff))
	copy(framed[v2.MsgPrefixSize:], packet)
	address := netip.MustParseAddr("192.0.2.2")
	first := &v1.A{Hdr: v1.RR_Header{Name: name, Rrtype: v1.TypeA, Class: v1.ClassINET, Ttl: 60}, A: address.AsSlice()}
	second := &v2.A{Hdr: v2.Header{Name: name, Class: v2.ClassINET, TTL: 60}, Addr: address}
	return fixture{query: packet, framedQuery: framed, v1Answers: []v1.RR{first}, v2Answers: []v2.RR{second}}
}

func v1RoundTrip(packet, output []byte, answer []v1.RR) ([]byte, error) {
	var request v1.Msg
	if err := request.Unpack(packet); err != nil {
		return nil, err
	}
	reply := v1.Msg{Id: request.Id, Response: true, Authoritative: true,
		RecursionDesired: request.RecursionDesired, CheckingDisabled: request.CheckingDisabled,
		Compress: true, Question: request.Question, Answer: answer}
	return reply.PackBuffer(output[:cap(output)])
}

func v2RoundTrip(framed, output []byte, answer []v2.RR) ([]byte, error) {
	request := v2.Msg{Data: framed}
	if err := request.Unpack(); err != nil {
		return nil, err
	}
	reply := v2.Msg{ID: request.ID, Response: true, Authoritative: true,
		RecursionDesired: request.RecursionDesired, CheckingDisabled: request.CheckingDisabled,
		Question: request.Question, Answer: answer, Data: output[:0]}
	if err := reply.Pack(); err != nil {
		return nil, err
	}
	return reply.Data, nil
}

func checkResponse(tb testing.TB, packet []byte, name string) {
	tb.Helper()
	var reply v1.Msg
	if err := reply.Unpack(packet); err != nil {
		tb.Fatal(err)
	}
	if reply.Id != 0x1234 || !reply.Response || !reply.Authoritative || !reply.RecursionDesired ||
		reply.RecursionAvailable || reply.AuthenticatedData || reply.Rcode != v1.RcodeSuccess ||
		len(reply.Question) != 1 || len(reply.Answer) != 1 || len(reply.Ns) != 0 || len(reply.Extra) != 0 {
		tb.Fatalf("response contract: %s", &reply)
	}
	answer, ok := reply.Answer[0].(*v1.A)
	if !ok || answer.A.String() != "192.0.2.2" || answer.Hdr.Ttl != 60 ||
		!strings.EqualFold(answer.Hdr.Name, name) || reply.Question[0].Name != name {
		tb.Fatalf("response content: %s", &reply)
	}
	framed := make([]byte, len(packet)+v2.MsgPrefixSize)
	copy(framed[v2.MsgPrefixSize:], packet)
	second := v2.Msg{Data: framed}
	if err := second.Unpack(); err != nil {
		tb.Fatal(err)
	}
	if len(second.Question) != 1 || len(second.Answer) != 1 || second.ID != 0x1234 ||
		!second.Authoritative || second.Question[0].Header().Name != name {
		tb.Fatalf("v2 interoperability: %s", &second)
	}
	secondAnswer, ok := second.Answer[0].(*v2.A)
	if !ok || secondAnswer.Addr.String() != "192.0.2.2" || secondAnswer.Hdr.TTL != 60 ||
		!strings.EqualFold(secondAnswer.Hdr.Name, name) {
		tb.Fatalf("v2 answer content: %s", &second)
	}
}

func TestASCIIPacketEquivalence(t *testing.T) {
	maximum := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 48) + ".example.test."
	for _, name := range []string{".", "www.example.test.", "WWW.Example.Test.", "under_score.example.test.", "a-b.example.test.", maximum} {
		t.Run(name, func(t *testing.T) {
			data := makeFixture(t, name)
			one, err := v1RoundTrip(data.query, make([]byte, 0, 512), data.v1Answers)
			if err != nil {
				t.Fatal(err)
			}
			two, err := v2RoundTrip(data.framedQuery, make([]byte, 0, 514), data.v2Answers)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(one, two[v2.MsgPrefixSize:]) {
				t.Fatalf("codec wire output differs: v1=%x v2=%x", one, two[v2.MsgPrefixSize:])
			}
			checkResponse(t, one, name)
			checkResponse(t, two[v2.MsgPrefixSize:], name)
		})
	}
}

func TestV2PresentationEscapeBoundary(t *testing.T) {
	// Decimal-escaped ASCII is a normal RFC 1035 presentation form. v2 documents
	// a raw-name convention without this syntax; qualify that contract boundary
	// rather than treating the two input representations as interchangeable.
	const escaped = `\119ww.example.test.`
	first := new(v1.Msg)
	first.SetQuestion(escaped, v1.TypeA)
	first.Id = 0x1234
	firstWire, err := first.Pack()
	if err != nil {
		t.Fatal(err)
	}
	second := v2.NewMsg(escaped, v2.TypeA)
	if second == nil {
		t.Log("v2 rejected the escaped name at construction")
		return
	}
	second.ID, second.RecursionDesired = first.Id, true
	if err := second.Pack(); err != nil {
		t.Logf("v2 explicitly rejected presentation escape: %v", err)
		return
	}
	var decoded v1.Msg
	if err := decoded.Unpack(second.Data[v2.MsgPrefixSize:]); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(firstWire, second.Data[v2.MsgPrefixSize:]) {
		t.Fatal("pinned dependency changed its escape contract; reassess the documented boundary")
	}
	t.Logf("v1 encodes the escaped letter as www; v2 treats its input according to its raw-name convention: %q", decoded.Question[0].Name)
}

func BenchmarkQueryUnpack(b *testing.B) {
	data := makeFixture(b, "www.example.test.")
	b.Run("V1", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data.query)))
		for b.Loop() {
			var message v1.Msg
			if err := message.Unpack(data.query); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("V2", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data.query)))
		for b.Loop() {
			message := v2.Msg{Data: data.framedQuery}
			if err := message.Unpack(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkQueryAndReply(b *testing.B) {
	data := makeFixture(b, "www.example.test.")
	for _, name := range []string{"V1Codec", "V2Codec"} {
		b.Run(name, func(b *testing.B) {
			buffer := make([]byte, 0, 514)
			var roundTrip func([]byte) ([]byte, error)
			switch name {
			case "V1Codec":
				roundTrip = func(dst []byte) ([]byte, error) { return v1RoundTrip(data.query, dst, data.v1Answers) }
			case "V2Codec":
				roundTrip = func(dst []byte) ([]byte, error) { return v2RoundTrip(data.framedQuery, dst, data.v2Answers) }
			}
			warm, err := roundTrip(buffer)
			if err != nil {
				b.Fatal(err)
			}
			packetBytes := len(warm)
			if name == "V2Codec" {
				packetBytes -= v2.MsgPrefixSize
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(data.query) + packetBytes))
			for b.Loop() {
				buffer, err = roundTrip(buffer[:0])
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(packetBytes), "response-bytes")
		})
	}
}

func BenchmarkPrebuiltReplyPack(b *testing.B) {
	data := makeFixture(b, "www.example.test.")
	b.Run("V1Reuse", func(b *testing.B) {
		var request v1.Msg
		if err := request.Unpack(data.query); err != nil {
			b.Fatal(err)
		}
		reply := v1.Msg{Id: 0x1234, Response: true, Authoritative: true, RecursionDesired: true,
			Question: request.Question, Answer: data.v1Answers, Compress: true}
		buffer := make([]byte, 512)
		packed, err := reply.PackBuffer(buffer)
		if err != nil {
			b.Fatal(err)
		}
		b.SetBytes(int64(len(packed)))
		b.ReportAllocs()
		for b.Loop() {
			if _, err := reply.PackBuffer(buffer); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("V2Reuse", func(b *testing.B) {
		request := v2.Msg{Data: data.framedQuery}
		if err := request.Unpack(); err != nil {
			b.Fatal(err)
		}
		reply := v2.Msg{ID: 0x1234, Response: true, Authoritative: true, RecursionDesired: true,
			Question: request.Question, Answer: data.v2Answers, Data: make([]byte, 0, 514)}
		if err := reply.Pack(); err != nil {
			b.Fatal(err)
		}
		b.SetBytes(int64(len(reply.Data) - v2.MsgPrefixSize))
		b.ReportAllocs()
		for b.Loop() {
			if err := reply.Pack(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestInputsUnchanged(t *testing.T) {
	data := makeFixture(t, "www.example.test.")
	queryBefore, framedBefore := slices.Clone(data.query), slices.Clone(data.framedQuery)
	_, firstErr := v1RoundTrip(data.query, make([]byte, 0, 512), data.v1Answers)
	_, secondErr := v2RoundTrip(data.framedQuery, make([]byte, 0, 514), data.v2Answers)
	if firstErr != nil || secondErr != nil || !bytes.Equal(queryBefore, data.query) || !bytes.Equal(framedBefore, data.framedQuery) {
		t.Fatalf("codec mutates shared input or fails: v1=%v v2=%v", firstErr, secondErr)
	}
}
