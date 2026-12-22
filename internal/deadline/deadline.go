// Package deadline bounds operations by a configured clock.
package deadline

import (
	"context"
	"time"

	"github.com/djylb/timeshim"
)

// clockContext ends by a clock other than the system clock. Its time is not
// revealed, because the network packages would compare it with the system clock.
type clockContext interface{ context.Context }

type hidden struct{ clockContext }

func (hidden) Deadline() (time.Time, bool) { return time.Time{}, false }

// WithTimeout returns a context that ends after d on clock. Context.Deadline
// reports only a time of the system clock.
func WithTimeout(ctx context.Context, clock timeshim.Clock, d time.Duration) (context.Context, context.CancelFunc) {
	bounded, cancel := timeshim.WithTimeout(ctx, clock, d)
	if clock == timeshim.Real {
		return bounded, cancel
	}
	return hidden{bounded}, cancel
}
