package flowrelay

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestUDPExpiryAndActivityAtSameInstant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const idle = 15 * time.Second
		activity := udpActivity{last: time.Now()}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		// The tick is already due; activity wins the lock before expiry
		// is checked. Both operations take place at the same instant.
		<-time.After(idle)
		activity.touch()
		if remaining := activity.remainingOrExpire(idle, cancel); remaining != idle || ctx.Err() != nil {
			t.Fatalf("activity at the boundary got %v remaining, cause %v", remaining, context.Cause(ctx))
		}

		// Reverse the order at the next boundary. A late activity update
		// cannot resurrect the context after idle has won.
		<-time.After(idle)
		activity.remainingOrExpire(idle, cancel)
		activity.touch()
		if !errors.Is(context.Cause(ctx), errUDPIdle) {
			t.Fatalf("expected terminal idle expiry, got %v", context.Cause(ctx))
		}
	})
}
