package authdns

// Transport identifies a DNS query transport.
type Transport uint8

const (
	// UDP is the default datagram transport.
	UDP Transport = iota
	// TCP is the unencrypted stream transport.
	TCP
	// DoT is DNS over TLS.
	DoT
	// DoH is DNS over HTTPS.
	DoH
	// DoQ is DNS over QUIC.
	DoQ
)

// IsStream reports whether a transport supports stream-sized messages.
func (t Transport) IsStream() bool { return t >= TCP && t <= DoQ }

// IsEncrypted reports whether DNS padding is appropriate.
func (t Transport) IsEncrypted() bool { return t >= DoT && t <= DoQ }

// String returns a stable transport label for logs and metrics.
func (t Transport) String() string {
	switch t {
	case UDP:
		return "udp"
	case TCP:
		return "tcp"
	case DoT:
		return "dot"
	case DoH:
		return "doh"
	case DoQ:
		return "doq"
	default:
		return "unknown"
	}
}
