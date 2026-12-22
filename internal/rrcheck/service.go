package rrcheck

import (
	"reflect"
	"slices"

	"github.com/miekg/dns"
)

// ServiceValid checks RFC 9460 service parameter dependencies before a record
// is copied or encoded. Unknown keys remain opaque.
func ServiceValid(record dns.RR) bool {
	var service *dns.SVCB
	switch rr := record.(type) {
	case *dns.SVCB:
		service = rr
	case *dns.HTTPS:
		service = &rr.SVCB
	default:
		return true
	}
	keys := make(map[dns.SVCBKey]bool, len(service.Value))
	var mandatory []dns.SVCBKey
	for _, param := range service.Value {
		if param == nil || reflect.ValueOf(param).Kind() == reflect.Pointer && reflect.ValueOf(param).IsNil() || keys[param.Key()] || param.Key() == 65535 {
			return false
		}
		keys[param.Key()] = true
		if service.Priority == 0 {
			continue
		}
		switch v := param.(type) {
		case *dns.SVCBMandatory:
			if len(v.Code) == 0 {
				return false
			}
			mandatory = v.Code
		case *dns.SVCBAlpn:
			if len(v.Alpn) == 0 || slices.Contains(v.Alpn, "") {
				return false
			}
		case *dns.SVCBIPv4Hint:
			if len(v.Hint) == 0 {
				return false
			}
		case *dns.SVCBIPv6Hint:
			if len(v.Hint) == 0 {
				return false
			}
		}
	}
	if service.Priority == 0 {
		return true
	}
	if keys[dns.SVCB_NO_DEFAULT_ALPN] && !keys[dns.SVCB_ALPN] {
		return false
	}
	for _, key := range mandatory {
		if key == dns.SVCB_MANDATORY || !keys[key] {
			return false
		}
		delete(keys, key)
	}
	return true
}
