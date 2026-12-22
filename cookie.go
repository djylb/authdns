package authdns

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/dchest/siphash"
	"github.com/miekg/dns"
)

// CookieJar shares RFC 9018 server secrets across listeners. A zero value
// disables cookies until Rotate installs the first secret.
type CookieJar struct{ active atomic.Pointer[[][16]byte] }

// Rotate atomically installs a 128-bit signing secret and additional keys
// accepted for verification during an anycast rollover. Use random secrets.
func (j *CookieJar) Rotate(current [16]byte, verify ...[16]byte) {
	keys := append([][16]byte{current}, verify...)
	j.active.Store(&keys)
}

func cookieMAC(key [16]byte, prefix []byte, addr netip.Addr) []byte {
	var buf [32]byte
	n := copy(buf[:], prefix)
	n += copy(buf[n:], addr.Unmap().AsSlice())
	input := buf[:n]
	mac := siphash.Hash(binary.LittleEndian.Uint64(key[:8]), binary.LittleEndian.Uint64(key[8:]), input)
	return binary.LittleEndian.AppendUint64(nil, mac)
}

func (e *extensions) cookieReply(j *CookieJar, client Client, now time.Time) int {
	if j == nil || e.cookie == nil {
		return dns.RcodeSuccess
	}
	keys := j.active.Load()
	if keys == nil {
		e.cookie = nil
		return dns.RcodeSuccess
	}
	data, err := hex.DecodeString(e.cookie.Cookie)
	e.cookie = nil
	if err != nil || len(data) != 8 && (len(data) < 16 || len(data) > 40) {
		return dns.RcodeFormatError
	}
	addr := client.Address.WithZone("")
	if !addr.IsValid() {
		return dns.RcodeServerFailure
	}
	stamp := uint32(now.Unix())
	verified := client.Transport.IsStream() || validCookie(*keys, data, addr, stamp)
	prefix := make([]byte, 12, 24)
	copy(prefix, data[:8])
	prefix[8] = 1
	prefix = binary.BigEndian.AppendUint32(prefix, stamp)
	prefix = append(prefix, cookieMAC((*keys)[0], prefix, addr)...)
	e.cookie = &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(prefix)}
	if len(data) == 8 || verified {
		return dns.RcodeSuccess
	}
	return dns.RcodeBadCookie
}

// validCookie checks a complete client and server cookie.
func validCookie(keys [][16]byte, data []byte, addr netip.Addr, stamp uint32) bool {
	if len(data) != 24 || data[8] != 1 {
		return false
	}
	if age := int32(stamp - binary.BigEndian.Uint32(data[12:16])); age < -300 || age > 3600 {
		return false
	}
	valid := 0
	for _, key := range keys {
		valid |= subtle.ConstantTimeCompare(data[16:], cookieMAC(key, data[:16], addr))
	}
	return valid == 1
}

// serviceCookie uses the query policy and the same key generation for the
// address proof and for the reply. A client cookie alone proves no address.
func (j *CookieJar) serviceCookie(packet []byte, client Client, now time.Time) (*dns.EDNS0_COOKIE, int, bool) {
	var message dns.Msg
	if j.active.Load() == nil || message.Unpack(packet) != nil {
		return nil, 0, false
	}
	if opt := message.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if cookie, ok := option.(*dns.EDNS0_COOKIE); ok {
				e := extensions{cookie: cookie}
				code := e.cookieReply(j, client, now)
				return e.cookie, code, code == 0 && e.cookie != nil && len(cookie.Cookie) > 16
			}
		}
	}
	return nil, 0, false
}
