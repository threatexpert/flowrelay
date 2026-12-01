package flowrelay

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

func (s *Session) beginUDP() (Outbound, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.ctx.Err() != nil {
		return nil, false
	}
	if s.udpStats.Current >= s.maxUDPFlows {
		s.udpStats.Rejected++
		return nil, false
	}
	s.workers.Add(1)
	s.udpStats.Current++
	if s.udpStats.Current > s.udpStats.Peak {
		s.udpStats.Peak = s.udpStats.Current
	}
	return s.outbound, true
}

func (s *Session) endUDP() {
	s.mu.Lock()
	s.udpStats.Current--
	s.mu.Unlock()
	s.workers.Done()
}
