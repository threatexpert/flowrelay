package flowrelay

import (
	"errors"
	"maps"
	"time"
)

type udpIdleTimeouts map[uint16]time.Duration
type udpIdleTimeoutsKey struct{}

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
