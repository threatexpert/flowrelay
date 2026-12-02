package flowrelay

import (
	"errors"
	"net"
)

// ErrUDPFlowLimit means that all UDP flow slots in the session are in use.
var ErrUDPFlowLimit = errors.New("flowrelay: UDP flow limit reached")

// DefaultMaxUDPFlows is the maximum number of concurrent UDP flows per session
// when Config.MaxUDPFlows is zero.
const DefaultMaxUDPFlows = 1024

// UDPStats describes UDP flow admission over the lifetime of one session.
type UDPStats struct {
	Current  int    // Admitted flows still running, including pending dials.
	Peak     int    // Highest simultaneous Current count.
	Rejected uint64 // New flow attempts dropped at capacity; retries can count again.
}

// UDPStats returns a consistent snapshot and remains available after Close.
func (s *Session) UDPStats() UDPStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udpStats
}

func (s *Session) beginUDP() (Outbound, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if s.udpStats.Current >= s.maxUDPFlows {
		s.udpStats.Rejected++
		return nil, ErrUDPFlowLimit
	}
	s.workers.Add(1)
	s.udpStats.Current++
	if s.udpStats.Current > s.udpStats.Peak {
		s.udpStats.Peak = s.udpStats.Current
	}
	return s.outbound, nil
}

func (s *Session) endUDP() {
	s.mu.Lock()
	s.udpStats.Current--
	s.mu.Unlock()
	s.workers.Done()
}
