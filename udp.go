package authdns

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// destinationConn returns the destination metadata as part of each remote
// address so that concurrent workers never share a mutable reply address.
type destinationConn struct {
	*net.UDPConn
	v4 *ipv4.PacketConn
	v6 *ipv6.PacketConn
}

type destination struct {
	net.Addr
	ip    net.IP
	index int
}

func socketAddress(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.AddrPort()
	case *net.UDPAddr:
		return v.AddrPort()
	}
	addr, _ := netip.ParseAddrPort(a.String())
	return addr
}

func packetSocket(c net.PacketConn) (net.PacketConn, error) {
	a := socketAddress(c.LocalAddr())
	if a.Port() == 853 {
		return nil, fmt.Errorf("%w: plaintext UDP port", ErrConfig)
	}
	if !a.Addr().IsUnspecified() {
		return c, nil
	}
	u, ok := c.(*net.UDPConn)
	if !ok {
		return nil, fmt.Errorf("%w: bind injected UDP sockets to a specific address", ErrConfig)
	}
	d := &destinationConn{UDPConn: u}
	var err error
	if a.Addr().Unmap().Is4() {
		d.v4 = ipv4.NewPacketConn(u)
		err = d.v4.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
	} else {
		d.v4 = ipv4.NewPacketConn(u) // IPv4-mapped clients on a dual-stack socket.
		d.v6 = ipv6.NewPacketConn(u)
		err = d.v6.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: UDP destination metadata: %w", ErrConfig, err)
	}
	return d, nil
}

func (d *destinationConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if d.v6 == nil {
		n, m, peer, err := d.v4.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if m == nil || m.Dst == nil {
			return 0, nil, ErrConfig
		}
		return n, destination{peer, m.Dst, m.IfIndex}, nil
	}
	n, m, peer, err := d.v6.ReadFrom(b)
	if err != nil {
		return 0, nil, err
	}
	if m == nil || m.Dst == nil {
		return 0, nil, ErrConfig
	}
	return n, destination{peer, m.Dst, m.IfIndex}, nil
}

func (d *destinationConn) WriteTo(b []byte, a net.Addr) (int, error) {
	peer, ok := a.(destination)
	if !ok {
		return 0, ErrConfig
	}
	if peer.ip.To4() != nil {
		return d.v4.WriteTo(b, &ipv4.ControlMessage{Src: peer.ip, IfIndex: peer.index}, peer.Addr)
	}
	return d.v6.WriteTo(b, &ipv6.ControlMessage{Src: peer.ip, IfIndex: peer.index}, peer.Addr)
}
