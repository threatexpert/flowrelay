package flowrelay_test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func mappedUDPService(t *testing.T, ctx context.Context, cfg flowrelay.Config) (*guestNetwork, net.PacketConn, *flowrelay.PortMapping) {
	t.Helper()
	cfg.Outbound = &stalledProxy{}
	n := newGuestConfigured(t, cfg)
	vmAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 8443}
	vm, err := gonet.DialUDP(n.guest, &vmAddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vm.Close() })
	mapping, err := n.session.MapUDP(ctx, netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddr("10.0.0.1"), netip.MustParseAddrPort("10.0.0.2:8443"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mapping.Close() })
	return n, vm, mapping
}

func hostUDPClient(t *testing.T, addr net.Addr) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, addr.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func readMappedUDP(t *testing.T, socket net.PacketConn, want []byte) net.Addr {
	t.Helper()
	if err := socket.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [4096]byte
	n, from, err := socket.ReadFrom(buf[:])
	if err != nil || !bytes.Equal(buf[:n], want) {
		t.Fatalf("read %d bytes from %v, err %v; want %d matching bytes", n, from, err, len(want))
	}
	return from
}

func TestUDPPortMappingKeepsSendersSeparate(t *testing.T) {
	n, vm, m := mappedUDPService(t, context.Background(), flowrelay.Config{})
	a, b := hostUDPClient(t, m.Addr()), hostUDPClient(t, m.Addr())
	send := func(c *net.UDPConn, body []byte) net.Addr {
		t.Helper()
		if _, err := c.Write(body); err != nil {
			t.Fatal(err)
		}
		return readMappedUDP(t, vm, body)
	}
	first := send(a, []byte("first"))
	second := send(b, bytes.Repeat([]byte{42}, 2048))
	if first.String() == second.String() || first.(*net.UDPAddr).IP.String() != "10.0.0.1" {
		t.Fatalf("VM saw sender addresses %s and %s", first, second)
	}
	if again := send(a, nil); again.String() != first.String() {
		t.Fatalf("same sender changed address: %s -> %s", first, again)
	}
	for _, reply := range []struct {
		from net.Addr
		to   *net.UDPConn
		body []byte
	}{{second, b, []byte("b")}, {first, a, nil}, {first, a, []byte("a")}} {
		if _, err := vm.WriteTo(reply.body, reply.from); err != nil {
			t.Fatal(err)
		}
		if addr := readMappedUDP(t, reply.to, reply.body); addr.String() != m.Addr().String() {
			t.Fatalf("response came from %v, want %v", addr, m.Addr())
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := n.session.UDPStats(); stats.Peak != 2 || stats.Current != 0 {
		t.Fatalf("UDP usage after mapping closed: %+v", stats)
	}
}

func TestUDPPortMappingIdleAndCapacity(t *testing.T) {
	cfg := flowrelay.Config{MaxUDPFlows: 1}
	if err := cfg.SetUDPIdleTimeout(8443, 550*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, vm, m := mappedUDPService(t, ctx, cfg)
	s := n.session
	other, err := s.MapUDP(ctx, netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddr("10.0.0.1"), netip.MustParseAddrPort("10.0.0.2:8443"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	a, b := hostUDPClient(t, m.Addr()), hostUDPClient(t, other.Addr())
	body := []byte{1}
	if _, err := a.Write(body); err != nil {
		t.Fatal(err)
	}
	first := readMappedUDP(t, vm, body)
	if _, err := b.Write([]byte("full")); err != nil {
		t.Fatal(err)
	}
	awaitUDPStats(t, s, flowrelay.UDPStats{Current: 1, Peak: 1, Rejected: 1})
	// A new outbound VM flow competes for the same session-wide slot.
	if _, err := n.dial(t, false).Write(body); err != nil {
		t.Fatal(err)
	}
	awaitUDPStats(t, s, flowrelay.UDPStats{Current: 1, Peak: 1, Rejected: 2})
	// VM-only traffic keeps the first association active across the original
	// timeout. When replies stop, the second sender can use the freed slot.
	for range 3 {
		time.Sleep(200 * time.Millisecond)
		if _, err := vm.WriteTo(body, first); err != nil {
			t.Fatal(err)
		}
		readMappedUDP(t, a, body)
	}
	awaitUDPStats(t, s, flowrelay.UDPStats{Peak: 1, Rejected: 2})
	if _, err := b.Write([]byte("retry")); err != nil {
		t.Fatal(err)
	}
	readMappedUDP(t, vm, []byte("retry"))
	cancel()
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if stats := s.UDPStats(); stats.Peak != 1 || stats.Current != 0 {
		t.Fatalf("UDP usage after cancel: %+v", stats)
	}
}
