package boltstore

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/djylb/authdns"
	"github.com/djylb/authdns/dnssec"
	"github.com/djylb/authdns/tsig"
	"github.com/miekg/dns"
)

func updateHandler(t *testing.T, s *authdns.Server, policy authdns.UpdatePolicy, rules ...authdns.UpdateRule) *authdns.UpdateHandler {
	t.Helper()
	var err error
	if policy.Authorize, err = authdns.AuthorizeRules(rules...); err != nil {
		t.Fatal(err)
	}
	h, err := authdns.NewUpdateHandler(authdns.UpdateConfig{Policy: policy, Commit: s.CommitUpdate})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestUpdateCredentials(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "auth"))
	s := connect(t, db, "primary", authdns.SigningPolicy{})
	seed(t, s)
	peer := netip.MustParseAddr("127.0.0.1")
	client := authdns.Client{Address: peer}
	rule := authdns.UpdateRule{Prefix: netip.PrefixFrom(peer, 32), KeyName: keyName, Origin: origin}
	makeUpdate := func() *dns.Msg {
		m := new(dns.Msg).SetUpdate(origin)
		m.Compress = true
		m.SetEdns0(1232, false)
		m.Insert([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "app.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 55)}})
		return m
	}
	secret := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, alg := range []string{dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512} {
		h := updateHandler(t, s, authdns.UpdatePolicy{Keys: []tsig.Key{{Name: keyName, Algorithm: alg, Secret: secret}}}, rule)
		raw, mac, err := dns.TsigGenerate(makeUpdate().SetTsig(keyName, alg, 300, time.Now().Unix()), secret, "", false)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := h.ServeUpdate(t.Context(), raw, client)
		if err != nil {
			t.Fatal(err)
		}
		if err = dns.TsigVerify(reply, secret, mac, false); err != nil {
			t.Fatal(err)
		}
		if alg == dns.HmacSHA1 {
			standard := updateHandler(t, s, authdns.UpdatePolicy{Keys: []tsig.Key{{Name: keyName, Secret: secret}}}, rule)
			bad, e := standard.ServeUpdate(t.Context(), raw, client)
			var refusal dns.Msg
			if e != nil || refusal.Unpack(bad) != nil {
				t.Fatal("legacy algorithm reply:", e)
			}
			if sig := refusal.IsTsig(); sig == nil || sig.Error != dns.RcodeBadKey {
				t.Fatal("legacy algorithm accepted by default")
			}
		}
	}
	k, err := dnssec.Generate(keyName, dns.ECDSAP256SHA256, 60)
	if err != nil {
		t.Fatal(err)
	}
	key := dns.KEY{DNSKEY: k.DNSKEY}
	key.Hdr.Rrtype = dns.TypeKEY
	key.Flags = 0
	response, err := dnssec.Generate("server.example.", dns.ED25519, 60)
	if err != nil {
		t.Fatal(err)
	}
	responseKey := dns.KEY{DNSKEY: response.DNSKEY}
	responseKey.Hdr.Rrtype = dns.TypeKEY
	responseKey.Flags = 0
	h := updateHandler(t, s, authdns.UpdatePolicy{PublicKeys: []dns.KEY{key}, ResponseKey: &authdns.SIG0Key{Key: responseKey, Private: response.Private}}, rule)
	now := uint32(time.Now().Unix())
	sig := dns.SIG{SignerName: keyName, Algorithm: key.Algorithm, KeyTag: key.KeyTag(), Inception: now - 30, Expiration: now + 30}
	raw, err := sig.Sign(k.Private, makeUpdate())
	if err != nil {
		t.Fatal(err)
	}
	reply, err := h.ServeUpdate(t.Context(), raw, client)
	if err != nil {
		t.Fatal(err)
	}
	var decoded dns.Msg
	if decoded.Unpack(reply) != nil || decoded.Rcode != dns.RcodeSuccess || decoded.IsEdns0() == nil || len(decoded.Extra) != 2 {
		t.Fatal(&decoded)
	}
	rs := decoded.Extra[1].(*dns.SIG)
	unsigned := slices.Clone(reply[:len(reply)-11-int(rs.Hdr.Rdlength)])
	binary.BigEndian.PutUint16(unsigned[10:], 1)
	signature, e := base64.StdEncoding.DecodeString(rs.Signature)
	if e != nil {
		t.Fatal(e)
	}
	payload := slices.Clone(reply[len(unsigned)+11 : len(reply)-len(signature)])
	payload = append(payload, raw...)
	payload = append(payload, unsigned...)
	if !ed25519.Verify(response.Private.Public().(ed25519.PublicKey), payload, signature) {
		t.Fatal("invalid SIG(0) transaction")
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, nil, tcp, authdns.NetworkOptions{Updates: h}) }()
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)); err != nil {
		t.Fatal(err)
	}
	msg, err := (&dns.Conn{Conn: conn}).ReadMsg()
	if err != nil || msg.Rcode != dns.RcodeSuccess {
		t.Fatal(err, msg)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	raw[0] ^= 1
	if _, err = h.ServeUpdate(t.Context(), raw, client); err == nil {
		t.Fatal("modified SIG(0) packet accepted")
	}
}

func TestUpdateMalformedSubnet(t *testing.T) {
	db := database(t, filepath.Join(t.TempDir(), "auth"))
	s := connect(t, db, "primary", authdns.SigningPolicy{})
	seed(t, s)
	peer := netip.MustParseAddr("192.0.2.1")
	secret := base64.StdEncoding.EncodeToString(make([]byte, 32))
	h := updateHandler(t, s, authdns.UpdatePolicy{Keys: []tsig.Key{{Name: keyName, Secret: secret}}}, authdns.UpdateRule{Prefix: netip.PrefixFrom(peer, 32), KeyName: keyName, Origin: origin})
	q := new(dns.Msg).SetUpdate(origin).SetEdns0(1232, false)
	q.Insert([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 33)}})
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: dns.EDNS0SUBNET, Data: []byte{0, 1, 24, 0, 192, 0}}}
	raw, _, err := dns.TsigGenerate(q.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix()), secret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := h.ServeUpdate(t.Context(), raw, authdns.Client{Address: peer})
	var m dns.Msg
	if err != nil || m.Unpack(reply) != nil || m.Rcode != dns.RcodeFormatError || s.Revision() != 1 {
		t.Fatal(err, m.Rcode, s.Revision())
	}
}
