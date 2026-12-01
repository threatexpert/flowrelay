package core

import (
	"context"
	"errors"
	"time"
)

// DeferredTCPConfig controls when the guest receives its TCP SYN-ACK.
// The zero value waits for the upstream connection.
// Zero cache settings select 30 seconds and 4096 failed connection attempts.
type DeferredTCPConfig struct {
	// Disabled lets the guest complete its handshake before dialing upstream.
	Disabled             bool
	Context              context.Context
	FailureCacheTTL      time.Duration
	FailureCacheCapacity int
}

func (input *DeferredTCPConfig) settings() (DeferredTCPConfig, error) {
	resolved := DeferredTCPConfig{Context: context.Background(), FailureCacheCapacity: 4096, FailureCacheTTL: 30 * time.Second}
	if input == nil {
		return resolved, nil
	}
	resolved.Disabled = input.Disabled
	switch {
	case input.FailureCacheCapacity < 0:
		return resolved, errors.New("flowrelay: negative limit for cached SYN failures")
	case input.FailureCacheTTL < 0:
		return resolved, errors.New("flowrelay: negative lifetime for cached SYN failures")
	}
	if input.FailureCacheCapacity > 0 {
		resolved.FailureCacheCapacity = input.FailureCacheCapacity
	}
	if input.FailureCacheTTL > 0 {
		resolved.FailureCacheTTL = input.FailureCacheTTL
	}
	if input.Context != nil {
		resolved.Context = input.Context
	}
	return resolved, nil
}
