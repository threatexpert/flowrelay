package core

import (
	"context"
	"errors"
	"time"
)

// DeferredTCPConfig delays the local SYN-ACK until the upstream connection is ready.
// Zero cache settings select 30 seconds and 4096 failed connection attempts.
type DeferredTCPConfig struct {
	Context              context.Context
	FailureCacheTTL      time.Duration
	FailureCacheCapacity int
}

func (input DeferredTCPConfig) settings() (DeferredTCPConfig, error) {
	resolved := DeferredTCPConfig{Context: context.Background(), FailureCacheCapacity: 4096, FailureCacheTTL: 30 * time.Second}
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
