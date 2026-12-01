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

func TestUDPIdleExpiryReleasesSlot(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'D'))
	if err != nil {
		t.Fatal(err)
	}
	cfg := flowrelay.Config{Outbound: proxy, MaxUDPFlows: 1}
	if err := cfg.SetUDPIdleTimeout(53, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	n := newGuestConfigured(t, cfg)
	guest := n.dialPort(t, false, 53)
	marker(t, guest, 'D')
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Peak: 1})
	marker(t, guest, 'D') // The same tuple can use the released slot.
	awaitUDPStats(t, n.session, flowrelay.UDPStats{Current: 1, Peak: 1})
}

func TestSOCKSControlDisconnectEndsUDPFlow(t *testing.T) {
	var network *guestNetwork
	reported := make(chan error, 1)
	// Closing the proxy's control TCP while the UDP flow is idle must
	// wake both pumps immediately, before the configured minute expires.
	t.Run("upstream_lifetime", func(upstream *testing.T) {
		proxy, err := socks5.New(socksEndpoint(upstream, 'U'))
		if err != nil {
			upstream.Fatal(err)
		}
		network = newGuestConfigured(t, flowrelay.Config{
			Outbound: proxy, MaxUDPFlows: 1, OnError: func(err error) { reported <- err },
		})
		marker(upstream, network.dial(t, false), 'U')
	})
	if t.Failed() {
		return
	}
	select {
	case err := <-reported:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("SOCKS control closed: got %v, want a closed UDP association", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no error after the SOCKS control connection closed")
	}
	awaitUDPStats(t, network.session, flowrelay.UDPStats{Peak: 1})
}
