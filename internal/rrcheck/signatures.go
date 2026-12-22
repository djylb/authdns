package rrcheck

import (
	"time"

	"github.com/miekg/dns"
)

// SignatureWindow intersects RRSIG intervals in serial space (RFC 4034
// section 3.1.5). The zero value imposes no restriction on unsigned data.
type SignatureWindow struct {
	start, span uint32
}

// Include rejects ambiguous lifetimes and signatures without a common
// serving interval. Each interval spans less than half the serial space,
// so only the later start can lie inside the other interval.
func (w *SignatureWindow) Include(sig *dns.RRSIG) bool {
	if sig == nil {
		return false
	}
	start, span := sig.Inception, sig.Expiration-sig.Inception
	if span == 0 || span >= 1<<31 {
		return false
	}
	if w.span != 0 {
		if offset := start - w.start; offset < w.span {
			span = min(span, w.span-offset)
		} else if offset := w.start - start; offset < span {
			start, span = w.start, min(w.span, span-offset)
		} else {
			return false
		}
	}
	w.start, w.span = start, span
	return true
}

// Contains treats expiration as a hard publication deadline.
func (w *SignatureWindow) Contains(now time.Time) bool {
	return w.span == 0 || uint32(now.Unix())-w.start < w.span
}

// Bounds anchors both endpoints in the same era around reference, including
// intervals that cross the 32-bit wrap.
func (w *SignatureWindow) Bounds(reference time.Time) (from, until time.Time) {
	if w.span == 0 {
		return time.Time{}, time.Time{}
	}
	offset := int32(w.start - uint32(reference.Unix()))
	from = reference.Truncate(time.Second).Add(time.Duration(offset) * time.Second)
	return from, from.Add(time.Duration(w.span) * time.Second)
}

// ValidAt checks an anchored serving interval. Zero bounds are open.
func ValidAt(now, from, until time.Time) bool {
	return (from.IsZero() || !now.Before(from)) && (until.IsZero() || now.Before(until))
}
