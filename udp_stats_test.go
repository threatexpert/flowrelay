package flowrelay_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func awaitUDPStats(t *testing.T, s *flowrelay.Session, want flowrelay.UDPStats) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		got := s.UDPStats()
		if got == want {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("UDPStats = %+v, want %+v", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

type firstUDPDialFails struct {
	flowrelay.Outbound
	calls   atomic.Int32
	started chan struct{}
	resume  chan struct{}
}

func (p *firstUDPDialFails) DialUDP(ctx context.Context, src, dst netip.AddrPort) (net.PacketConn, error) {
	if p.calls.Add(1) == 1 {
		close(p.started)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.resume:
			return nil, errors.New("association refused")
		}
	}
	return p.Outbound.DialUDP(ctx, src, dst)
}

func TestUDPFlowLimitOverWire(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'U'))
	if err != nil {
		t.Fatal(err)
	}
	out := &firstUDPDialFails{Outbound: proxy, started: make(chan struct{}), resume: make(chan struct{})}
	n := newGuestConfigured(t, flowrelay.Config{Outbound: out, MaxUDPFlows: 1})
	other := newGuestConfigured(t, flowrelay.Config{Outbound: proxy, MaxUDPFlows: 1})
	first, next := n.dial(t, false), n.dial(t, false)
	send := func(c net.Conn) {
		t.Helper()
		if _, err := c.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
	}
	send(first)
	select {
	case <-out.started:
	case <-time.After(3 * time.Second):
		t.Fatal("first association did not start")
	}
	send(next)
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 1, Peak: 1, Rejected: 1})
	if got := out.calls.Load(); got != 1 {
		t.Fatalf("%d outbound dials while full", got)
	}
	independent := other.dial(t, false)
	marker(t, independent, 'U')
	awaitUDPStats(t, other.session, flowrelay.UDPStats{Current: 1, Peak: 1})

	close(out.resume)
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Peak: 1, Rejected: 1})
	marker(t, next, 'U') // The previously rejected tuple can now open a flow.
	send(first)
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 1, Peak: 1, Rejected: 2})
	marker(t, next, 'U') // The admitted tuple continues forwarding at capacity.
	if got := out.calls.Load(); got != 2 {
		t.Fatalf("expected two outbound dials, got %d", got)
	}
	n.session.Close()
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Peak: 1, Rejected: 2})
	marker(t, independent, 'U')
	awaitUDPStats(t, other.session, flowrelay.UDPStats{Current: 1, Peak: 1})
}

func TestProductCancelsOneUDPFlow(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'U'))
	if err != nil {
		t.Fatal(err)
	}
	cancels := make(chan context.CancelFunc, 3)
	n := newGuestConfigured(t, flowrelay.Config{
		Outbound: proxy, MaxUDPFlows: 2,
		ServeUDP: func(parent context.Context, guest adapter.UDPConn, out flowrelay.Outbound) error {
			ctx, cancel := context.WithCancel(parent)
			defer cancel()
			cancels <- cancel
			return flowrelay.ForwardUDP(ctx, guest, out)
		},
	})
	first, second := n.dialPort(t, false, 53), n.dialPort(t, false, 53)
	marker(t, first, 'U')
	stopFirst := <-cancels
	marker(t, second, 'U')
	<-cancels
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 2, Peak: 2})
	stopFirst()
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 1, Peak: 2})
	marker(t, second, 'U')
	marker(t, n.dialPort(t, false, 53), 'U')
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 2, Peak: 2})
}

// Only Close is used by the blocking custom handler in this test.
type closeOnlyUDP struct{ adapter.UDPConn }

func (*closeOnlyUDP) Close() error { return nil }

func TestDefaultUDPFlowLimitConcurrent(t *testing.T) {
	var served atomic.Int32
	n := newGuestConfigured(t, flowrelay.Config{
		Outbound: &stalledProxy{},
		ServeUDP: func(ctx context.Context, _ adapter.UDPConn, _ flowrelay.Outbound) error {
			served.Add(1)
			<-ctx.Done()
			return ctx.Err()
		},
	})
	const want = 1024
	const extra = 7
	var attempts sync.WaitGroup
	for range want + extra {
		attempts.Go(func() { n.session.HandleUDP(&closeOnlyUDP{}) })
	}
	attempts.Wait()
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: want, Peak: want, Rejected: extra})
	n.session.Close()
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Peak: want, Rejected: extra})
	if got := served.Load(); got != want {
		t.Fatalf("%d custom handlers ran, want %d", got, want)
	}
}

func TestNegativeMaxUDPFlows(t *testing.T) {
	link := channel.New(8, 1500, "")
	defer link.Close()
	if s, err := flowrelay.Start(t.Context(), flowrelay.Config{Link: link, Outbound: &stalledProxy{}, MaxUDPFlows: -1}); err == nil {
		s.Close()
		t.Fatal("negative MaxUDPFlows accepted")
	}
}

type shortDeadlineGuest struct {
	adapter.UDPConn
	first time.Duration
	once  sync.Once
}

// Record the real forwarding policy, but expire the test endpoint promptly.
func (g *shortDeadlineGuest) SetDeadline(deadline time.Time) error {
	g.once.Do(func() { g.first = time.Until(deadline) })
	return g.UDPConn.SetDeadline(time.Now().Add(50 * time.Millisecond))
}

func TestUDPIdleExpiryReleasesSlot(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'D'))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		first time.Duration
		err   error
	}
	done := make(chan result, 1)
	cfg := flowrelay.Config{
		Outbound: proxy, MaxUDPFlows: 1,
		ServeUDP: func(ctx context.Context, g adapter.UDPConn, out flowrelay.Outbound) error {
			wrapped := &shortDeadlineGuest{UDPConn: g}
			err := flowrelay.ForwardUDP(ctx, wrapped, out)
			done <- result{wrapped.first, err}
			return err
		},
	}
	standard := newGuestConfigured(t, cfg)
	set := func(port uint16, idle time.Duration) {
		t.Helper()
		if err := cfg.SetUDPIdleTimeout(port, idle); err != nil {
			t.Fatal(err)
		}
	}
	set(53, 15*time.Second)
	dns := newGuestConfigured(t, cfg)
	set(443, 9*time.Second)
	set(53, 0)
	if err := cfg.SetUDPIdleTimeout(443, -time.Second); err == nil {
		t.Fatal("negative timeout accepted")
	}
	other := newGuestConfigured(t, cfg)
	for _, tc := range []struct {
		n    *guestNetwork
		port uint16
		idle time.Duration
	}{
		{standard, 53, time.Minute},
		{dns, 53, 15 * time.Second},
		{dns, 443, time.Minute},
		{other, 53, time.Minute},
		{other, 443, 9 * time.Second},
	} {
		c := tc.n.dialPort(t, false, tc.port)
		if _, err := c.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-done:
			if r.err != nil || r.first < tc.idle-time.Second || r.first > tc.idle {
				t.Fatalf("port %d: first deadline in %v, error %v; want %v idle expiry", tc.port, r.first, r.err, tc.idle)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("port %d: idle flow did not exit", tc.port)
		}
		awaitUDPStats(t, tc.n.session, flowrelay.UDPStats{Peak: 1})
	}
}

type pauseRefreshOutbound struct {
	flowrelay.Outbound
	blocked chan struct{}
	resume  chan struct{}
	applied chan time.Time
}

func (o *pauseRefreshOutbound) DialUDP(ctx context.Context, src, dst netip.AddrPort) (net.PacketConn, error) {
	pc, err := o.Outbound.DialUDP(ctx, src, dst)
	if err != nil {
		return nil, err
	}
	return &pauseRefreshConn{PacketConn: pc, out: o}, nil
}

type pauseRefreshConn struct {
	net.PacketConn
	out   *pauseRefreshOutbound
	calls atomic.Int32
}

func (p *pauseRefreshConn) SetDeadline(deadline time.Time) error {
	if p.calls.Add(1) == 2 { // Pause the first traffic refresh just before the last setter.
		close(p.out.blocked)
		<-p.out.resume
	}
	err := p.PacketConn.SetDeadline(deadline)
	p.out.applied <- deadline
	return err
}

func TestUDPRefreshCannotOverwriteNewerDeadline(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'R'))
	if err != nil {
		t.Fatal(err)
	}
	out := &pauseRefreshOutbound{Outbound: proxy, blocked: make(chan struct{}), resume: make(chan struct{}), applied: make(chan time.Time, 3)}
	var release sync.Once
	resume := func() { release.Do(func() { close(out.resume) }) }
	n := newGuest(t, out)
	defer resume()
	c := n.dial(t, false)
	marker(t, c, 'R') // Both directions can finish writing while the earlier refresh is paused.
	deadline := time.After(3 * time.Second)
	next := func() time.Time {
		t.Helper()
		select {
		case d := <-out.applied:
			return d
		case <-deadline:
			t.Fatal("missing UDP deadline update")
			return time.Time{}
		}
	}
	initial := next()
	select {
	case <-out.blocked:
	case <-deadline:
		t.Fatal("first traffic refresh did not enter")
	}
	// Without serialization the other pump applies its newer deadline while
	// the earlier setter is blocked; releasing the setter then moves it back.
	var earlier time.Time
	select {
	case earlier = <-out.applied:
		t.Error("second refresh overtook the blocked first refresh")
	case <-time.After(100 * time.Millisecond):
	}
	resume()
	if earlier.IsZero() {
		earlier = next()
	}
	later := next()
	if earlier.Before(initial) || later.Before(earlier) {
		t.Errorf("deadlines regressed: %v, %v, %v", initial, earlier, later)
	}
}
