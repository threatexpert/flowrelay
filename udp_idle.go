package flowrelay

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"
)

type udpIdleTimeouts map[uint16]time.Duration
type udpIdleTimeoutsKey struct{}

var errUDPIdle = errors.New("flowrelay: UDP flow timed out")

func udpIdleTimeout(ctx context.Context, port uint16) time.Duration {
	overrides, _ := ctx.Value(udpIdleTimeoutsKey{}).(udpIdleTimeouts)
	if idle := overrides[port]; idle > 0 {
		return idle
	}
	return time.Minute
}

type udpActivity struct {
	mu   sync.Mutex
	last time.Time
}

func (a *udpActivity) touch() {
	a.mu.Lock()
	a.last = time.Now()
	a.mu.Unlock()
}

// Serialize the decision to end the flow with successful traffic in either
// direction. Once stop records expiry, a later touch cannot reopen the flow.
func (a *udpActivity) remainingOrExpire(timeout time.Duration, stop context.CancelCauseFunc) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if left := time.Until(a.last.Add(timeout)); left > 0 {
		return left
	}
	stop(errUDPIdle)
	return 0
}

// SetUDPIdleTimeout sets the idle timeout for a UDP destination port. Zero
// restores the one-minute default for that port. Negative durations are invalid.
// Changes apply to sessions started with this config after the call.
func (c *Config) SetUDPIdleTimeout(port uint16, idle time.Duration) error {
	if idle < 0 {
		return errors.New("flowrelay: UDP idle timeout must be nonnegative")
	}
	if c.udpIdleTimeouts[port] == idle {
		return nil
	}
	// Config copies and active sessions share the previous, immutable map.
	updated := make(udpIdleTimeouts, len(c.udpIdleTimeouts))
	maps.Copy(updated, c.udpIdleTimeouts)
	if idle == 0 {
		delete(updated, port)
	} else {
		updated[port] = idle
	}
	c.udpIdleTimeouts = updated
	return nil
}
