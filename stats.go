package authdns

import (
	"sync/atomic"

	"github.com/miekg/dns"
)

// Stats contains aggregate monotonic counters. No client addresses or query names
// are retained. Reading it is lock-free; fields are individually sampled.
type Stats struct {
	Queries   uint64
	Responses uint64
	Fast      uint64
	NXDOMAIN  uint64
	NoData    uint64
	ServFail  uint64
	Refused   uint64
	Truncated uint64
	Limited   uint64
	Malformed uint64
}

type counters struct {
	queries   atomic.Uint64
	responses atomic.Uint64
	fast      atomic.Uint64
	nxdomain  atomic.Uint64
	nodata    atomic.Uint64
	servfail  atomic.Uint64
	refused   atomic.Uint64
	truncated atomic.Uint64
	limited   atomic.Uint64
	malformed atomic.Uint64
}

// Stats returns the current aggregate counters. Answer and Explain are pure
// previews and do not change transport counters; AppendReply and Serve do.
func (s *Server) Stats() Stats {
	return Stats{
		Queries: s.stats.queries.Load(), Responses: s.stats.responses.Load(),
		Fast: s.stats.fast.Load(), NXDOMAIN: s.stats.nxdomain.Load(),
		NoData: s.stats.nodata.Load(), ServFail: s.stats.servfail.Load(),
		Refused: s.stats.refused.Load(), Truncated: s.stats.truncated.Load(),
		Limited: s.stats.limited.Load(), Malformed: s.stats.malformed.Load(),
	}
}

func (s *Server) observe(response *dns.Msg, match string) {
	s.stats.responses.Add(1)
	if response.Truncated {
		s.stats.truncated.Add(1)
	}
	switch response.Rcode {
	case dns.RcodeNameError:
		s.stats.nxdomain.Add(1)
	case dns.RcodeServerFailure:
		s.stats.servfail.Add(1)
	case dns.RcodeRefused:
		s.stats.refused.Add(1)
	case dns.RcodeFormatError:
		s.stats.malformed.Add(1)
	}
	if match == "nodata" {
		s.stats.nodata.Add(1)
	}
}
