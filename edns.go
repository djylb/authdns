package authdns

import (
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

type extensions struct {
	cookie    *dns.EDNS0_COOKIE
	option    *dns.OPT
	ecs       *dns.EDNS0_SUBNET
	prefix    netip.Prefix
	errorCode uint16
	padding   bool
}

func udpLimit(opt *dns.OPT) int { return min(1232, max(dns.MinMsgSize, int(opt.UDPSize()))) }

func parseExtensions(message *dns.Msg) (extensions, int) {
	var out extensions
	for _, record := range message.Extra {
		opt, ok := record.(*dns.OPT)
		if !ok || opt == nil || out.option != nil || opt.Hdr.Name != "." {
			return out, dns.RcodeFormatError
		}
		out.option = opt
		if opt.Version() != 0 {
			return out, dns.RcodeBadVers
		}
		for _, option := range opt.Option {
			switch value := option.(type) {
			case *dns.EDNS0_COOKIE:
				if value == nil {
					return out, dns.RcodeFormatError
				}
				if out.cookie == nil {
					out.cookie = value
				}
				continue
			case *dns.EDNS0_PADDING:
				out.padding = true
				continue
			}
			subnet, isSubnet := option.(*dns.EDNS0_SUBNET)
			if !isSubnet {
				continue
			}
			if subnet == nil || out.ecs != nil || subnet.SourceScope != 0 {
				return out, dns.RcodeFormatError
			}
			var addr netip.Addr
			var valid bool
			switch subnet.Family {
			case 1:
				addr, valid = netip.AddrFromSlice(subnet.Address.To4())
			case 2:
				addr, valid = netip.AddrFromSlice(subnet.Address.To16())
			}
			if !valid || int(subnet.SourceNetmask) > addr.BitLen() {
				return out, dns.RcodeFormatError
			}
			prefix := netip.PrefixFrom(addr, int(subnet.SourceNetmask))
			if prefix.Masked().Addr() != addr {
				return out, dns.RcodeFormatError
			}
			out.ecs, out.prefix = subnet, prefix
		}
	}
	return out, dns.RcodeSuccess
}

func (e *extensions) attach(message *dns.Msg, scope uint8) {
	if e.option == nil {
		return
	}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.SetDo(e.option.Do())
	message.Extra = append(message.Extra, opt)
	if e.cookie != nil {
		opt.Option = append(opt.Option, e.cookie)
	}
	if e.ecs != nil {
		subnet := *e.ecs
		subnet.Address = append(net.IP(nil), e.ecs.Address...)
		subnet.SourceScope = scope
		opt.Option = append(opt.Option, &subnet)
	}
	if e.errorCode != 0 {
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: e.errorCode})
	}
}
