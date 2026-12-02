package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// ValidateGuestTarget checks a gateway source and guest service address on one
// IP link. IPv4-mapped addresses are treated as IPv4. Link-local addresses are
// scoped to this engine's NIC, so callers must omit textual zone identifiers.
func ValidateGuestTarget(source netip.Addr, target netip.AddrPort) error {
	if source.Zone() != "" || target.Addr().Zone() != "" {
		return errors.New("flowrelay: guest dial addresses must omit zones")
	}
	source, dest := source.Unmap(), target.Addr().Unmap()
	if !(source.IsGlobalUnicast() || source.IsLinkLocalUnicast()) {
		return errors.New("flowrelay: guest dial source must be a unicast interface address")
	}
	if !(dest.IsGlobalUnicast() || dest.IsLinkLocalUnicast()) || target.Port() == 0 {
		return errors.New("flowrelay: guest target requires a unicast interface address and nonzero port")
	}
	if source.Is4() != dest.Is4() {
		return errors.New("flowrelay: guest source and target address families differ")
	}
	return nil
}

// DialGuestTCP opens a TCP connection to the guest through this engine's link.
// The source is the gateway address reachable by the guest. The caller owns
// the returned connection; ctx controls only the handshake.
func (e *Engine) DialGuestTCP(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	return e.dialGuest(ctx, source, target, tcp.ProtocolNumber)
}

// DialGuestUDP opens a connected datagram socket through this engine's link.
// Each Read or Write handles one datagram. The caller closes the connection;
// ctx applies only to setup, which does not wait for a response from the guest.
func (e *Engine) DialGuestUDP(ctx context.Context, source netip.Addr, target netip.AddrPort) (net.Conn, error) {
	return e.dialGuest(ctx, source, target, udp.ProtocolNumber)
}

func (e *Engine) dialGuest(ctx context.Context, source netip.Addr, target netip.AddrPort, transport tcpip.TransportProtocolNumber) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("flowrelay: guest dial requires a context")
	}
	if err := ValidateGuestTarget(source, target); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !e.enter() {
		return nil, net.ErrClosed
	}
	defer e.workers.Done()

	source = source.Unmap()
	family := ipv6.ProtocolNumber
	if source.Is4() {
		family = ipv4.ProtocolNumber
	}
	local := tcpip.FullAddress{NIC: e.nic, Addr: tcpip.AddrFromSlice(source.AsSlice())}
	remote := tcpip.FullAddress{NIC: e.nic, Addr: tcpip.AddrFromSlice(target.Addr().Unmap().AsSlice()), Port: target.Port()}
	var conn net.Conn
	var err error
	if transport == tcp.ProtocolNumber {
		dialCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(e.shutdown, cancel)
		conn, err = gonet.DialTCPWithBind(dialCtx, e.Stack, local, remote, family)
		stop()
		cancel()
	} else {
		var c *gonet.UDPConn
		c, err = gonet.DialUDP(e.Stack, &local, &remote, family)
		if err == nil {
			guest := &guestUDPConn{UDPConn: c}
			guest.stop = context.AfterFunc(e.shutdown, guest.interrupt)
			conn = guest
		}
	}
	if err != nil {
		if e.shutdown.Err() != nil {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	if e.shutdown.Err() != nil {
		conn.Close()
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

type guestUDPConn struct {
	*gonet.UDPConn
	stop func() bool
}

func (c *guestUDPConn) interrupt() {
	// A blocked gonet write can miss its close notification if the endpoint
	// closes just before it registers the waiter. The deadline also wakes it.
	_ = c.SetDeadline(time.Now())
	_ = c.UDPConn.Close()
}

func (c *guestUDPConn) Close() error {
	c.stop()
	c.interrupt()
	return nil
}
