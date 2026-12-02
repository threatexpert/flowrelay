package flowrelay_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/threatexpert/flowrelay"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestPortMappingStartFailures(t *testing.T) {
	n := newGuest(t, &stalledProxy{})
	source := netip.MustParseAddr("10.0.0.1")
	target := netip.MustParseAddrPort("10.0.0.2:443")
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	for _, start := range []func(context.Context, netip.AddrPort, netip.Addr, netip.AddrPort) (*flowrelay.PortMapping, error){n.session.MapTCP, n.session.MapUDP} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := start(ctx, loopback, source, target); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled mapping: %v", err)
		}
		if _, err := start(t.Context(), loopback, netip.MustParseAddr("fd00::1"), target); err == nil {
			t.Fatal("accepted mismatched guest address families")
		}
		mapping, err := start(t.Context(), loopback, source, target)
		if err != nil {
			t.Fatal(err)
		}
		bound := netip.MustParseAddrPort(mapping.Addr().String())
		if duplicate, err := start(t.Context(), bound, source, target); err == nil {
			duplicate.Close()
			t.Fatal("accepted a second mapping on an occupied port")
		}
		mapping.Close()
	}
	// A failed bind must release its session worker and allow shutdown.
	n.session.Close()
	if _, err := n.session.MapUDP(t.Context(), loopback, source, target); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed session: %v", err)
	}
}

func TestPortMappingsIPv4HostToIPv6VM(t *testing.T) {
	target := netip.MustParseAddrPort("[fd00::2]:443")
	source := netip.MustParseAddr("fd00::1")
	vmAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16(target.Addr().As16()), Port: target.Port()}
	n := newGuest(t, &stalledProxy{dialed: make(chan struct{}), refuse: make(chan struct{})})
	if err := n.guest.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: vmAddr.Addr.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	n.guest.SetRouteTable(append(n.guest.GetRouteTable(), tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1}))
	vmTCP, err := gonet.ListenTCP(n.guest, vmAddr, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer vmTCP.Close()
	vmUDP, err := gonet.DialUDP(n.guest, &vmAddr, nil, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer vmUDP.Close()

	tcpMapping, err := n.session.MapTCP(t.Context(), netip.MustParseAddrPort("127.0.0.1:0"), source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpMapping.Close()
	host := tcpMapping.Addr().(*net.TCPAddr).AddrPort()
	udpMapping, err := n.session.MapUDP(t.Context(), host, source, target)
	if err != nil {
		t.Fatal(err)
	}
	defer udpMapping.Close()
	client, service := openMappedPair(t, tcpMapping, vmTCP)
	if peer := service.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); peer != source {
		t.Fatalf("VM TCP peer %s, want %s", peer, source)
	}
	recv := func(from, to net.Conn, msg string) {
		t.Helper()
		if _, err := io.WriteString(from, msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(to, got); err != nil || string(got) != msg {
			t.Fatalf("read %q, %v; want %q", got, err, msg)
		}
	}
	recv(client, service, "request")
	recv(service, client, "response")

	udpClient := hostUDPClient(t, udpMapping.Addr())
	if _, err := udpClient.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	peer := readMappedUDP(t, vmUDP, []byte("query"))
	if addr := peer.(*net.UDPAddr).AddrPort().Addr(); addr != source {
		t.Fatalf("VM UDP peer %s, want %s", addr, source)
	}
	if _, err := vmUDP.WriteTo([]byte("answer"), peer); err != nil {
		t.Fatal(err)
	}
	readMappedUDP(t, udpClient, []byte("answer"))
}
