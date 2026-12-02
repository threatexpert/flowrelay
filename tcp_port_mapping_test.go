package flowrelay_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

type countingTCPOutbound struct {
	flowrelay.Outbound
	calls atomic.Int32
}

func (o *countingTCPOutbound) DialTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error) {
	o.calls.Add(1)
	return o.Outbound.DialTCP(ctx, src, dst)
}

func mapGuestHTTPS(t *testing.T, ctx context.Context, n *guestNetwork) *flowrelay.PortMapping {
	t.Helper()
	mapping, err := n.session.MapTCP(ctx, netip.MustParseAddrPort("127.0.0.1:0"),
		netip.MustParseAddr("10.0.0.1"), netip.MustParseAddrPort("10.0.0.2:443"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mapping.Close() })
	return mapping
}

func openMappedPair(t *testing.T, mapping *flowrelay.PortMapping, guestListener net.Listener) (*net.TCPConn, net.Conn) {
	t.Helper()
	client, err := net.DialTimeout("tcp4", mapping.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := guestListener.Accept()
		accepted <- acceptResult{conn, err}
	}()
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatal(result.err)
		}
		t.Cleanup(func() { result.conn.Close() })
		for _, conn := range []net.Conn{client, result.conn} {
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		return client.(*net.TCPConn), result.conn
	case <-time.After(3 * time.Second):
		t.Fatal("VM received no connection")
		return nil, nil
	}
}

func expectMappedSocketClosed(t *testing.T, c net.Conn) {
	t.Helper()
	var b [1]byte
	_, err := c.Read(b[:])
	var timeout net.Error
	if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatalf("reading after closing mapping: got %v, want EOF or reset", err)
	}
}

func expectMappingListenerReleased(t *testing.T, addr net.Addr) {
	t.Helper()
	ln, err := net.Listen("tcp4", addr.String())
	if err != nil {
		t.Fatalf("listener %s still bound after closing mapping: %v", addr, err)
	}
	ln.Close()
}

func TestTCPPortMappingVMService(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 'S'))
	if err != nil {
		t.Fatal(err)
	}
	out := &countingTCPOutbound{Outbound: proxy}
	n := newGuest(t, out)
	vm, err := gonet.ListenTCP(n.guest, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()
	first := mapGuestHTTPS(t, t.Context(), n)
	second := mapGuestHTTPS(t, t.Context(), n)
	firstClient, _ := openMappedPair(t, first, vm)
	client, service := openMappedPair(t, second, vm)
	if peer := service.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); peer != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("VM saw source %s, want 10.0.0.1", peer)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	expectMappedSocketClosed(t, firstClient)
	expectMappingListenerReleased(t, first.Addr())
	if calls := out.calls.Load(); calls != 0 {
		t.Fatalf("mapped connections triggered %d outbound TCP dials", calls)
	}
	// The VM can still reach its ordinary upstream while the mapping is active.
	marker(t, n.dial(t, true), 'S')

	if _, err := io.WriteString(client, "request"); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(service); err != nil || string(data) != "request" {
		t.Fatalf("VM received %q, %v", data, err)
	}
	if _, err := io.WriteString(service, "response"); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(client); err != nil || string(data) != "response" {
		t.Fatalf("client received %q, %v after half-close", data, err)
	}
	if calls := out.calls.Load(); calls != 1 {
		t.Fatalf("expected one VM-initiated TCP dial, got %d", calls)
	}

	// A session close owns all remaining mappings, including accepted clients.
	active, _ := openMappedPair(t, second, vm)
	n.session.Close()
	expectMappedSocketClosed(t, active)
	expectMappingListenerReleased(t, second.Addr())
}

func TestTCPPortMappingCancelDuringGuestHandshake(t *testing.T) {
	n := newGuest(t, &stalledProxy{dialed: make(chan struct{}), refuse: make(chan struct{})})
	n.stopWire()
	n.wire.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mapping := mapGuestHTTPS(t, ctx, n)
	client, err := net.DialTimeout("tcp4", mapping.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	syn := n.egress.ReadContext(wait)
	if syn == nil {
		t.Fatal("missing connection attempt on isolated VM link")
	}
	syn.DecRef()
	cancel()
	if err := client.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	expectMappedSocketClosed(t, client)
	// Synchronize with the asynchronous cancellation before testing port reuse.
	if err := mapping.Close(); err != nil {
		t.Fatal(err)
	}
	expectMappingListenerReleased(t, mapping.Addr())
}
