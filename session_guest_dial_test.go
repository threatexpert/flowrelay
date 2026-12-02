package flowrelay_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

type unexpectedGuestOutbound struct{ t *testing.T }

func (o unexpectedGuestOutbound) DialTCP(_ context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	o.t.Errorf("guest dial reached outbound TCP: %s -> %s", src, dst)
	return nil, net.ErrClosed
}

func (o unexpectedGuestOutbound) DialUDP(_ context.Context, src, dst netip.AddrPort) (net.PacketConn, error) {
	o.t.Errorf("guest dial reached outbound UDP: %s -> %s", src, dst)
	return nil, net.ErrClosed
}

func TestSessionGuestDialRoundTrip(t *testing.T) {
	n := newGuest(t, unexpectedGuestOutbound{t})
	source := netip.MustParseAddr("10.0.0.1")
	target := netip.MustParseAddrPort("10.0.0.2:443")
	service := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(target.Addr().As4()), Port: target.Port()}
	listener, err := gonet.ListenTCP(n.guest, service, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	udpServer, err := gonet.DialUDP(n.guest, &service, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udpServer.Close()

	setup, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	tcp, err := n.session.DialGuestTCP(setup, source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := n.session.DialGuestUDP(setup, source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	cancel() // Both established connections must outlive their setup context.

	tcpServer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer tcpServer.Close()
	if peer := tcpServer.RemoteAddr().(*net.TCPAddr).AddrPort(); peer.Addr() != source {
		t.Fatalf("VM saw TCP peer %s, want address %s", peer, source)
	}
	for _, c := range []net.Conn{tcp, tcpServer, udp} {
		if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	transfer := func(from, to net.Conn, want string) {
		t.Helper()
		if _, err := io.WriteString(from, want); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != want {
			t.Fatalf("data = %q, %v; want %q", buf, err, want)
		}
	}
	transfer(tcp, tcpServer, "request")
	transfer(tcpServer, tcp, "response")
	if _, err := udp.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	peer := readMappedUDP(t, udpServer, []byte("query"))
	if addr := peer.(*net.UDPAddr).AddrPort().Addr(); addr != source {
		t.Fatalf("VM saw UDP peer %s, want address %s", peer, source)
	}
	if _, err := udpServer.WriteTo([]byte("reply"), peer); err != nil {
		t.Fatal(err)
	}
	var reply [16]byte
	if size, err := udp.Read(reply[:]); err != nil || string(reply[:size]) != "reply" {
		t.Fatalf("UDP reply = %q, %v", reply[:size], err)
	}

	readErrors := make(chan error, 2)
	for _, c := range []net.Conn{tcp, udp} {
		if err := c.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go func() {
			var b [1]byte
			_, err := c.Read(b[:])
			readErrors <- err
		}()
	}
	n.session.Close()
	for range 2 {
		select {
		case err := <-readErrors:
			if err == nil {
				t.Fatal("session closed but a guest connection is still readable")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("session close left a guest connection blocked")
		}
	}
}

func TestSessionGuestDialCloseDuringHandshake(t *testing.T) {
	n := newGuest(t, unexpectedGuestOutbound{t})
	n.stopWire()
	n.wire.Wait()
	source := netip.MustParseAddr("10.0.0.1")
	target := netip.MustParseAddrPort("10.0.0.2:443")
	done := make(chan error, 1)
	go func() {
		c, err := n.session.DialGuestTCP(t.Context(), source, target)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for {
		packet := n.egress.ReadContext(ctx)
		if packet == nil {
			t.Fatal("pending TCP handshake sent no SYN")
		}
		syn := packet.TransportProtocolNumber == header.TCPProtocolNumber &&
			header.TCP(packet.TransportHeader().Slice()).Flags()&header.TCPFlagSyn != 0
		packet.DecRef()
		if syn {
			break
		}
	}
	n.session.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("pending TCP dial returned %v, want net.ErrClosed", err)
		}
	case <-ctx.Done():
		t.Fatal("closing the session did not interrupt the handshake")
	}
}

func TestSessionGuestDialUDPFlowLimit(t *testing.T) {
	n := newGuestConfigured(t, flowrelay.Config{Outbound: unexpectedGuestOutbound{t}, MaxUDPFlows: 1})
	source := netip.MustParseAddr("10.0.0.1")
	target := netip.MustParseAddrPort("10.0.0.2:443")
	dial := func() net.Conn {
		t.Helper()
		c, err := n.session.DialGuestUDP(t.Context(), source, target)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := dial()
	if c, err := n.session.DialGuestUDP(t.Context(), source, target); !errors.Is(err, flowrelay.ErrUDPFlowLimit) || c != nil {
		t.Fatalf("second dial returned %v, %v; want nil, ErrUDPFlowLimit", c, err)
	}
	// Keeping the next association live while closing the first twice detects
	// an accidental second decrement of the session's shared limit.
	first.Close()
	second := dial()
	defer second.Close()
	first.Close()
	want := flowrelay.UDPStats{Current: 1, Peak: 1, Rejected: 1}
	if got := n.session.UDPStats(); got != want {
		t.Fatalf("after first association closed twice: %+v, want %+v", got, want)
	}
	// CloseWithReset flushes before core shuts down. From this point onward
	// the session itself must reject every new dial, even when at capacity.
	err := n.session.CloseWithReset(func() error {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		for _, try := range []func(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error){n.session.DialGuestTCP, n.session.DialGuestUDP} {
			c, err := try(ctx, source, target)
			if c != nil {
				c.Close()
			}
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("guest dial during reset returned %v, want net.ErrClosed", err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want.Current = 0
	if got := n.session.UDPStats(); got != want {
		t.Fatalf("after session shutdown: %+v, want %+v", got, want)
	}
}
