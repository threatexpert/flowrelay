package flowrelay_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core"
	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// A guest gVisor stack exchanges IP packets with the actual session. Each
// upstream is a real loopback SOCKS5 server with a distinct TCP/UDP reply.
type guestNetwork struct {
	session         *flowrelay.Session
	guest           *stack.Stack
	ingress, egress *channel.Endpoint
	stopWire        context.CancelFunc
	wire            sync.WaitGroup
}

// Simulate the next NIC receiving an independent frame with no transport metadata.
func deliver(frame *stack.PacketBuffer, nic *channel.Endpoint) {
	defer frame.DecRef()
	bytes := frame.ToView()
	copy := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(bytes)})
	defer copy.DecRef()
	nic.InjectInbound(frame.NetworkProtocolNumber, copy)
}

func newGuest(t testing.TB, out flowrelay.Outbound) *guestNetwork {
	t.Helper()
	return newGuestConfigured(t, flowrelay.Config{Outbound: out, DeferredTCP: &core.DeferredTCPConfig{}})
}

func newGuestConfigured(t testing.TB, cfg flowrelay.Config) *guestNetwork {
	t.Helper()
	n := &guestNetwork{ingress: channel.New(256, 1500, ""), egress: channel.New(256, 1500, "")}
	var err error
	cfg.Link = n.egress
	n.session, err = flowrelay.Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.guest = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if err := n.guest.CreateNIC(1, n.ingress); err != nil {
		t.Fatal(err)
	}
	a := tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
	if err := n.guest.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	n.guest.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	ctx, stop := context.WithCancel(context.Background())
	n.stopWire = stop
	pump := func(from, to *channel.Endpoint) {
		for {
			p := from.ReadContext(ctx)
			if p == nil {
				return
			}
			deliver(p, to)
		}
	}
	n.wire.Go(func() { pump(n.ingress, n.egress) })
	n.wire.Go(func() { pump(n.egress, n.ingress) })
	t.Cleanup(func() { stop(); n.wire.Wait(); n.session.Close(); n.guest.Close(); n.guest.Wait() })
	return n
}

func (n *guestNetwork) dial(t testing.TB, stream bool) net.Conn {
	t.Helper()
	return n.dialPort(t, stream, 443)
}

func (n *guestNetwork) dialPort(t testing.TB, stream bool, port uint16) net.Conn {
	t.Helper()
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{192, 0, 2, 3}), Port: port}
	if stream {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := gonet.DialContextTCP(ctx, n.guest, addr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	c, err := gonet.DialUDP(n.guest, nil, &addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func marker(t *testing.T, c net.Conn, want byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != want {
		t.Fatalf("proxy marker %q, want %q (err=%v)", b[0], want, err)
	}
}

func TestSessionSwitchKeepsExistingFlowsAndOtherVM(t *testing.T) {
	upstream := func(mark byte) *socks5.Client {
		c, err := socks5.New(socksEndpoint(t, mark))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := upstream('A'), upstream('B')
	n, other := newGuest(t, a), newGuest(t, a)
	oldTCP, oldUDP := n.dial(t, true), n.dial(t, false)
	otherTCP := other.dial(t, true)
	marker(t, oldTCP, 'A')
	marker(t, oldUDP, 'A')
	if err := n.session.SetOutbound(b); err != nil {
		t.Fatal(err)
	}
	marker(t, n.dial(t, true), 'B')
	marker(t, n.dial(t, false), 'B')
	marker(t, oldTCP, 'A')
	marker(t, oldUDP, 'A')
	marker(t, otherTCP, 'A')
	n.stopWire()
	n.wire.Wait()
	// GuestGate pauses the old link and writes every reset to the VM before
	// replacing the forwarding generation.
	if err := n.session.CloseWithReset(func() error {
		for p := n.egress.Read(); p != nil; p = n.egress.Read() {
			deliver(p, n.ingress)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	oldTCP.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	_, err := oldTCP.Read(buf[:])
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() || err == io.EOF {
		t.Fatalf("expected guest reset, got %v", err)
	}
	if err := n.session.SetOutbound(a); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("switch after stop: %v", err)
	}
	marker(t, otherTCP, 'A')
}
