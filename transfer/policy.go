package transfer

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/djylb/authdns/internal/dnsname"
	"github.com/djylb/authdns/internal/transaction"
	"github.com/djylb/authdns/tsig"
)

// Peer authorizes transfers and NOTIFY for some zones. The source prefix, the
// TSIG key and the zone must all match. Use a host prefix for one server.
type Peer struct {
	Prefix  netip.Prefix
	KeyName string
	Zones   []string
	// SourceOnly authorizes the prefix without a key, for a peer that cannot
	// sign. KeyName must then be empty. Anyone who can send from the prefix
	// can read these zones. A request that does carry a TSIG must still verify.
	SourceOnly bool
}

// Policy lists the credentials and peers of a Handler. Its zero value refuses
// every request.
type Policy struct {
	Keys  []tsig.Key
	Peers []Peer
}

// policy is the validated immutable form that one request pins.
type policy struct {
	keys  transaction.Keyring
	peers []Peer
}

func newPolicy(input Policy) (*policy, error) {
	keys, err := newKeyring(input.Keys)
	if err != nil {
		return nil, err
	}
	p := &policy{keys: keys, peers: slices.Clone(input.Peers)}
	for i := range p.peers {
		peer := &p.peers[i]
		if !peer.Prefix.IsValid() || peer.Prefix != peer.Prefix.Masked() || peer.Prefix.Addr().Is4In6() || len(peer.Zones) == 0 || peer.SourceOnly != (peer.KeyName == "") {
			return nil, fmt.Errorf("%w: peer", ErrConfig)
		}
		if !peer.SourceOnly {
			peer.KeyName, err = dnsname.Canonical(peer.KeyName)
			if _, known := keys[peer.KeyName]; err != nil || !known {
				return nil, fmt.Errorf("%w: peer key", ErrConfig)
			}
		}
		peer.Zones = slices.Clone(peer.Zones)
		for j, zone := range peer.Zones {
			peer.Zones[j], err = dnsname.Canonical(zone)
			if err != nil {
				return nil, fmt.Errorf("%w: peer zone", ErrConfig)
			}
		}
	}
	return p, nil
}

// QueryKeys pins the current TSIG keys for an ordinary query. Transfer
// permissions apply only to transfers and notifications.
func (h *Handler) QueryKeys() transaction.Source {
	return h.policy.Load().keys.Source()
}

// authorized matches a verified canonical key name, or none for an unsigned
// request, against the peers.
func (p *policy) authorized(source netip.Addr, key, origin string) bool {
	return slices.ContainsFunc(p.peers, func(peer Peer) bool {
		return (peer.SourceOnly || peer.KeyName == key) && peer.Prefix.Contains(source) && slices.Contains(peer.Zones, origin)
	})
}

func newKeyring(keys []tsig.Key) (transaction.Keyring, error) {
	ring, err := transaction.NewKeyring(keys)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}
	return ring, nil
}
