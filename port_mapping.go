package flowrelay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/threatexpert/flowrelay/core"
)

// PortMapping owns one host listener and the guest flows opened through it.
type PortMapping struct {
	addr   net.Addr
	cancel context.CancelFunc
	done   chan struct{}
}

// Addr returns the bound host address, including the allocated port when
// the requested listen port was zero.
func (m *PortMapping) Addr() net.Addr { return m.addr }

// Close releases the host port, interrupts active flows, and waits for their
// workers. It can be called repeatedly or concurrently by the mapping owner.
func (m *PortMapping) Close() error {
	m.cancel()
	<-m.done
	return nil
}

// MapTCP listens on a host address and forwards each connection to target
// through this session's guest link. The guest sees gatewayIP as the source.
// Canceling ctx, closing the mapping, or stopping the session ends the mapping.
func (s *Session) MapTCP(ctx context.Context, listen netip.AddrPort, gatewayIP netip.Addr, target netip.AddrPort) (*PortMapping, error) {
	if err := s.beginMapping(ctx, listen, gatewayIP, target); err != nil {
		return nil, err
	}
	listener, err := net.ListenTCP(mappingNetwork("tcp", listen), net.TCPAddrFromAddrPort(listen))
	if err != nil {
		s.workers.Done()
		return nil, err
	}
	return s.runMapping(ctx, listener.Addr(), listener, func(ctx context.Context) {
		s.serveMappedTCP(ctx, listener, gatewayIP, target)
	})
}

// MapUDP forwards datagrams on a host socket to target through the guest link.
// Each host peer gets its own guest-side association. Associations count toward
// MaxUDPFlows and use the idle timeout configured for the guest target port.
// The context and handle have the same lifetime semantics as MapTCP.
func (s *Session) MapUDP(ctx context.Context, listen netip.AddrPort, gatewayIP netip.Addr, target netip.AddrPort) (*PortMapping, error) {
	if err := s.beginMapping(ctx, listen, gatewayIP, target); err != nil {
		return nil, err
	}
	socket, err := net.ListenUDP(mappingNetwork("udp", listen), net.UDPAddrFromAddrPort(listen))
	if err != nil {
		s.workers.Done()
		return nil, err
	}
	return s.runMapping(ctx, socket.LocalAddr(), socket, func(ctx context.Context) {
		s.serveMappedUDP(ctx, socket, gatewayIP, target)
	})
}

func mappingNetwork(protocol string, listen netip.AddrPort) string {
	if listen.Addr().Unmap().Is4() {
		return protocol + "4"
	}
	return protocol + "6"
}

func (s *Session) beginMapping(ctx context.Context, listen netip.AddrPort, source netip.Addr, target netip.AddrPort) error {
	if ctx == nil || !listen.IsValid() {
		return errors.New("flowrelay: mapping requires a context and host listen address")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := core.ValidateGuestTarget(source, target); err != nil {
		return err
	}
	if _, ok := s.begin(); !ok {
		return net.ErrClosed
	}
	return nil
}

func (s *Session) runMapping(parent context.Context, addr net.Addr, socket io.Closer, serve func(context.Context)) (*PortMapping, error) {
	// Recheck both lifetimes after binding the host port.
	err := parent.Err()
	if s.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		socket.Close()
		s.workers.Done()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	stopSessionWatch := context.AfterFunc(s.ctx, cancel)
	m := &PortMapping{addr: addr, cancel: cancel, done: make(chan struct{})}
	socketClosed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		socket.Close()
		close(socketClosed)
	})
	go func() {
		defer s.workers.Done()
		defer close(m.done)
		serve(ctx)
		cancel()
		<-socketClosed
		stopSessionWatch()
	}()
	return m, nil
}

func (s *Session) serveMappedTCP(parent context.Context, listener *net.TCPListener, source netip.Addr, target netip.AddrPort) {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	for {
		host, err := listener.AcceptTCP()
		if err != nil {
			if ctx.Err() == nil {
				s.report(err)
			}
			return
		}
		workers.Go(func() {
			defer host.Close()
			guest, err := s.DialGuestTCP(ctx, source, target)
			if err == nil {
				defer guest.Close()
				err = RelayTCP(ctx, guest, host)
			}
			if err != nil && ctx.Err() == nil {
				s.report(fmt.Errorf("flowrelay: TCP mapping to %s: %w", target, err))
			}
		})
	}
}
