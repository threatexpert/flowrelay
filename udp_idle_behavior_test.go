package flowrelay_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Each write below is exactly one byte, so net.Pipe can stand in for a
// datagram socket while preserving interruptible, blocking reads and writes.
type idlePipe struct {
	net.Conn
	port      uint16
	source    net.Addr
	deadlines atomic.Int32
}

func (p *idlePipe) ID() stack.TransportEndpointID {
	return stack.TransportEndpointID{
		LocalAddress: tcpip.AddrFrom4([4]byte{192, 0, 2, 1}), LocalPort: p.port,
		RemoteAddress: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), RemotePort: 54321,
	}
}

func (p *idlePipe) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.source, err
}

func (p *idlePipe) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

func (p *idlePipe) SetDeadline(t time.Time) error {
	p.deadlines.Add(1)
	return p.Conn.SetDeadline(t)
}

type idleOutbound struct {
	flowrelay.Outbound
	conn net.PacketConn
}

func (o idleOutbound) DialUDP(context.Context, netip.AddrPort, netip.AddrPort) (net.PacketConn, error) {
	return o.conn, nil
}

type idleFlow struct {
	client, server           net.Conn
	guestSocket, relaySocket *idlePipe
	cancel                   context.CancelCauseFunc
	done                     chan error
}

func startIdleFlow(ctx context.Context, port uint16) idleFlow {
	ctx, cancel := context.WithCancelCause(ctx)
	client, guest := net.Pipe()
	server, remote := net.Pipe()
	// A custom guest or outbound can arrive with a dial-time deadline.
	// ForwardUDP takes over both endpoints under its own idle policy.
	for _, conn := range []net.Conn{guest, remote} {
		_ = conn.SetDeadline(time.Now().Add(time.Millisecond))
	}
	f := idleFlow{
		client: client, server: server,
		guestSocket: &idlePipe{Conn: guest, port: port},
		relaySocket: &idlePipe{Conn: remote, source: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(port)}},
		cancel:      cancel, done: make(chan error, 1),
	}
	go func() {
		f.done <- flowrelay.ForwardUDP(ctx, f.guestSocket, idleOutbound{conn: f.relaySocket})
	}()
	synctest.Wait()
	return f
}

func (f idleFlow) close() {
	f.cancel(nil)
	f.client.Close()
	f.server.Close()
}

func (f idleFlow) checkActive(t *testing.T) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-f.done:
		t.Fatalf("flow ended early: %v", err)
	default:
	}
}

func (f idleFlow) checkEnded(t *testing.T, want error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-f.done:
		if !errors.Is(err, want) {
			t.Fatalf("forwarding ended with %v, want %v", err, want)
		}
	default:
		t.Fatalf("forwarder is still running, want %v", want)
	}
}

func passDatagram(t *testing.T, src, dst net.Conn, marker byte) {
	t.Helper()
	if _, err := src.Write([]byte{marker}); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := io.ReadFull(dst, buf[:]); err != nil || buf[0] != marker {
		t.Fatalf("received %v, %v; want %d", buf, err, marker)
	}
	synctest.Wait()
}

func TestUDPForwardingHonorsSessionPolicy(t *testing.T) {
	// Obtain the context exactly as a custom ServeUDP delegating to ForwardUDP
	// would. Keep the real gVisor stack outside the virtual clock.
	contexts := make(chan context.Context, 1)
	cfg := flowrelay.Config{
		Outbound: &stalledProxy{},
		ServeUDP: func(ctx context.Context, _ adapter.UDPConn, _ flowrelay.Outbound) error {
			contexts <- context.WithoutCancel(ctx)
			return nil
		},
	}
	snapshot := func() context.Context {
		session := newGuestConfigured(t, cfg).session
		session.HandleUDP(&closeOnlyUDP{})
		return <-contexts
	}
	defaults := snapshot()
	if err := cfg.SetUDPIdleTimeout(53, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	dns := snapshot()
	if err := cfg.SetUDPIdleTimeout(53, 0); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetUDPIdleTimeout(443, 9*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetUDPIdleTimeout(443, -time.Second); err == nil {
		t.Fatal("negative idle override accepted")
	}
	overridden := snapshot()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		port uint16
		idle time.Duration
	}{
		{"default_53", defaults, 53, time.Minute},
		{"configured_53", dns, 53, 15 * time.Second},
		{"default_443", dns, 443, time.Minute},
		{"cleared_53", overridden, 53, time.Minute},
		{"configured_443", overridden, 443, 9 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := startIdleFlow(tc.ctx, tc.port)
				defer f.close()
				// Send one datagram just before the original expiry, then
				// another in the other direction just before the renewed expiry.
				time.Sleep(tc.idle - time.Nanosecond)
				passDatagram(t, f.client, f.server, 1)
				time.Sleep(tc.idle - time.Nanosecond)
				passDatagram(t, f.server, f.client, 2)
				time.Sleep(tc.idle - time.Nanosecond)
				f.checkActive(t)
				time.Sleep(time.Nanosecond)
				f.checkEnded(t, nil)
			})
		})
	}
}

func TestUDPActivityWithoutPerPacketDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startIdleFlow(context.Background(), 443)
		defer f.close()
		guestCalls, remoteCalls := f.guestSocket.deadlines.Load(), f.relaySocket.deadlines.Load()
		for range 8 {
			passDatagram(t, f.client, f.server, 1)
			passDatagram(t, f.server, f.client, 2)
		}
		if f.guestSocket.deadlines.Load() != guestCalls || f.relaySocket.deadlines.Load() != remoteCalls {
			t.Fatal("forwarding valid datagrams changed socket deadlines")
		}
		time.Sleep(time.Minute - time.Nanosecond)
		// Be ready to receive an incorrectly forwarded reply, so a blocked
		// test reader cannot accidentally mask a renewal.
		forwarded := make(chan bool, 1)
		go func() {
			var b [1]byte
			_, err := f.client.Read(b[:])
			forwarded <- err == nil
		}()
		f.relaySocket.source = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 444}
		if _, err := f.server.Write([]byte{3}); err != nil {
			t.Fatal(err)
		}
		f.checkActive(t)
		time.Sleep(time.Nanosecond)
		f.checkEnded(t, nil)
		if <-forwarded {
			t.Fatal("datagram from an unrelated source reached the guest")
		}
	})
}

func TestUDPReverseTrafficKeepsBlockedWriteAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := startIdleFlow(context.Background(), 443)
		defer f.close()
		// The reply is held in the write to the guest until the guest reads.
		if _, err := f.server.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(time.Minute - time.Nanosecond)
		passDatagram(t, f.client, f.server, 2)
		time.Sleep(2 * time.Nanosecond)
		f.checkActive(t)
		var b [1]byte
		if _, err := io.ReadFull(f.client, b[:]); err != nil || b[0] != 1 {
			t.Fatalf("pending reply lost: %v, %v", b, err)
		}
		synctest.Wait()
		time.Sleep(time.Minute - time.Nanosecond)
		f.checkActive(t)
		time.Sleep(time.Nanosecond)
		f.checkEnded(t, nil)
	})
}

func TestUDPBlockedIOAndTermination(t *testing.T) {
	upstreamLost := errors.New("upstream lost")
	for _, blocked := range []string{"reads", "writes"} {
		for _, cause := range []string{"idle", "cancel", "custom_cancel", "parent_deadline", "upstream_eof", "upstream_timeout"} {
			t.Run(blocked+"/"+cause, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					parent := context.Background()
					if cause == "parent_deadline" {
						var cancel context.CancelFunc
						parent, cancel = context.WithTimeout(parent, time.Second)
						defer cancel()
					}
					f := startIdleFlow(parent, 443)
					defer f.close()
					if blocked == "writes" {
						// Both relay reads have received a datagram; neither
						// destination consumes it. Both relay writes must wake.
						for _, conn := range []net.Conn{f.client, f.server} {
							if _, err := conn.Write([]byte{1}); err != nil {
								t.Fatal(err)
							}
						}
					}
					f.checkActive(t)
					switch cause {
					case "idle":
						time.Sleep(time.Minute)
						f.checkEnded(t, nil)
					case "cancel":
						f.cancel(nil)
						f.checkEnded(t, context.Canceled)
					case "custom_cancel":
						f.cancel(upstreamLost)
						f.checkEnded(t, upstreamLost)
					case "parent_deadline":
						time.Sleep(time.Second)
						f.checkEnded(t, context.DeadlineExceeded)
					case "upstream_eof":
						time.Sleep(time.Minute - time.Nanosecond)
						f.server.Close()
						if blocked == "reads" {
							f.checkEnded(t, io.EOF)
						} else {
							f.checkEnded(t, io.ErrClosedPipe)
						}
					case "upstream_timeout":
						if err := f.relaySocket.SetDeadline(time.Now()); err != nil {
							t.Fatal(err)
						}
						f.checkEnded(t, nil)
					}
				})
			})
		}
	}
}
