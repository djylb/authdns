package authdns

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/authdns/internal/rrcheck"
	"github.com/djylb/authdns/internal/tsig"
	"github.com/miekg/dns"
)

// miekg/dns dispatches TCP frames serially per connection. Keep the actual
// signed wire image on that connection so compression offsets remain intact.
type updateAddr struct {
	net.Addr
	packet []byte
}

type updateReader struct{ dns.Reader }

func (r updateReader) ReadTCP(c net.Conn, timeout time.Duration) ([]byte, error) {
	raw, err := r.Reader.ReadTCP(c, timeout)
	if dc, ok := c.(*deadlineConn); ok {
		var addr *updateAddr
		if err == nil && len(raw) >= 12 {
			addr = &updateAddr{dc.Conn.RemoteAddr(), slices.Clone(raw)}
		}
		dc.update.Store(addr)
	}
	return raw, err
}

func (c *deadlineConn) RemoteAddr() net.Addr {
	if addr := c.update.Load(); addr != nil {
		return addr
	}
	return c.Conn.RemoteAddr()
}

func (h *UpdateHandler) sigReply(ctx context.Context, m *dns.Msg, raw []byte, peer netip.Addr) *dns.Msg {
	if m.Response || m.Opcode != dns.OpcodeUpdate || len(m.Extra) == 0 || len(m.Extra) > 2 {
		return nil
	}
	sig, ok := m.Extra[len(m.Extra)-1].(*dns.SIG)
	if !ok || sig.Hdr.Name != "." || sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Labels != 0 || sig.TypeCovered != 0 || sig.OrigTtl != 0 || sig.Expiration-sig.Inception > 600 {
		return nil
	}
	name, err := Name(sig.SignerName)
	key := h.public[name]
	if err != nil || key == nil || key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm || sig.Verify(key, raw) != nil {
		return nil
	}
	if !rrcheck.ValidSubnetWire(raw) {
		return tsig.Reply(m, dns.RcodeFormatError)
	}
	return tsig.Reply(m, h.process(ctx, m, peer.Unmap(), name))
}

// SIG0Key pairs the host's KEY with a concurrent signing handle.
type SIG0Key struct {
	Key     dns.KEY
	Private crypto.Signer
}

func (k SIG0Key) valid() bool {
	if k.Private == nil || k.Key.Hdr.Rrtype != dns.TypeKEY || k.Key.Hdr.Class != dns.ClassINET || k.Key.Protocol != 3 {
		return false
	}
	switch k.Key.Algorithm {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
	default:
		return false
	}
	if _, err := Name(k.Key.Hdr.Name); err != nil {
		return false
	}
	now := uint32(time.Now().Unix())
	probe := dns.SIG{SignerName: k.Key.Hdr.Name, Algorithm: k.Key.Algorithm, KeyTag: k.Key.KeyTag(), Inception: now - 30, Expiration: now + 30}
	b, err := probe.Sign(k.Private, new(dns.Msg).SetQuestion(".", dns.TypeSOA))
	return err == nil && probe.Verify(&k.Key, b) == nil
}

// RFC 2931 section 3.1 covers the SIG RDATA prefix, the complete signed
// request and the response with the pre-signature additional count.
func (k SIG0Key) sign(request []byte, m *dns.Msg, limit int, now time.Time) ([]byte, error) {
	sig := &dns.SIG{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY}, SignerName: k.Key.Hdr.Name, Algorithm: k.Key.Algorithm, KeyTag: k.Key.KeyTag(), Inception: uint32(now.Unix() - 30), Expiration: uint32(now.Unix() + 30)}
	prefix := make([]byte, dns.Len(sig))
	end, err := dns.PackRR(sig, prefix, 0, nil, false)
	if err != nil {
		return nil, err
	}
	body, err := m.Pack()
	if err != nil {
		return nil, err
	}
	data := prefix[11:end:end]
	data = append(data, request...)
	data = append(data, body...)
	var hash crypto.Hash
	switch sig.Algorithm {
	case dns.RSASHA256, dns.ECDSAP256SHA256:
		hash = crypto.SHA256
	case dns.RSASHA512:
		hash = crypto.SHA512
	case dns.ECDSAP384SHA384:
		hash = crypto.SHA384
	case dns.ED25519:
	default:
		return nil, ErrConfig
	}
	if hash != 0 {
		h := hash.New()
		h.Write(data)
		data = h.Sum(nil)
	}
	signature, err := k.Private.Sign(rand.Reader, data, hash)
	if err != nil {
		return nil, err
	}
	if sig.Algorithm == dns.ECDSAP256SHA256 || sig.Algorithm == dns.ECDSAP384SHA384 {
		var pair struct{ R, S *big.Int }
		n := hash.Size()
		if rest, e := asn1.Unmarshal(signature, &pair); e != nil || len(rest) != 0 || pair.R == nil || pair.S == nil || pair.R.BitLen() > 8*n || pair.S.BitLen() > 8*n {
			return nil, ErrConfig
		}
		signature = make([]byte, n*2)
		pair.R.FillBytes(signature[:n])
		pair.S.FillBytes(signature[n:])
	}
	sig.Signature = base64.StdEncoding.EncodeToString(signature)
	if len(body)+end+len(signature) > limit {
		if m.Truncated {
			return nil, ErrPacket
		}
		// RFC 2931 section 3 retains the question and transaction signature.
		m.Truncated, m.Rcode = true, dns.RcodeSuccess
		m.Answer, m.Ns, m.Extra = nil, nil, nil
		return k.sign(request, m, limit, now)
	}
	result := body
	result = append(result, make([]byte, dns.Len(sig))...)
	end, err = dns.PackRR(sig, result, len(body), nil, false)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(result[10:], uint16(len(m.Extra)+1))
	return result[:end], nil
}
