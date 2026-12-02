// Package flowrelay forwards TCP and UDP from a layer-3 link through an
// application-supplied upstream. Sessions do not share sockets, policy or caches.
package flowrelay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/threatexpert/flowrelay/core"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Outbound opens a connection for one guest flow. src and dst are the original
// application addresses. DialTCP must wait for the upstream CONNECT reply.
// Both dials must honor cancellation throughout setup. The returned connection
// belongs to the caller and must survive cancellation of the dial context.
type Outbound interface {
	DialTCP(ctx context.Context, src, dst netip.AddrPort) (net.Conn, error)
	DialUDP(ctx context.Context, src, dst netip.AddrPort) (net.PacketConn, error)
}

type Config struct {
	// Link must support idempotent Close, which must interrupt blocked device I/O.
	// It may implement LinkFailure() <-chan error to report a terminal I/O failure.
	Link     stack.LinkEndpoint
	Outbound Outbound
	// DeferredTCP defaults to waiting for the outbound before sending SYN-ACK.
	// Set Disabled for local-first handshakes. Start supplies the session context.
	DeferredTCP *core.DeferredTCPConfig
	RejectIPv6  bool
	// MaxUDPFlows limits simultaneous UDP flows, including pending dials,
	// custom ServeUDP handlers, host peers using MapUDP, and DialGuestUDP sockets.
	// Zero uses DefaultMaxUDPFlows. Negative values are invalid.
	MaxUDPFlows     int
	udpIdleTimeouts udpIdleTimeouts

	// Optional synchronous flow handlers. They run in separate goroutines.
	// The session closes the supplied connections on return or shutdown.
	// Call RelayTCP or ForwardUDP to use the default forwarding behavior.
	ServeTCP func(context.Context, adapter.TCPConn, net.Conn) error
	ServeUDP func(context.Context, adapter.UDPConn, Outbound) error
	// OnError receives dial/relay failures and may be called concurrently.
	OnError func(error)
}

type Session struct {
	linkFailure chan error
	ctx         context.Context
	cancel      context.CancelFunc
	link        stack.LinkEndpoint
	stack       *core.Engine
	serveTCP    func(context.Context, adapter.TCPConn, net.Conn) error
	serveUDP    func(context.Context, adapter.UDPConn, Outbound) error
	onError     func(error)

	mu          sync.Mutex
	outbound    Outbound
	closing     bool
	workers     sync.WaitGroup
	maxUDPFlows int
	udpStats    UDPStats
	once        sync.Once
	closeErr    error
}

// Start attaches a link. On success the session owns the link until Close.
// On failure the caller must close the link. Canceling parent closes the session.
func Start(parent context.Context, c Config) (*Session, error) {
	if parent == nil || c.Link == nil || c.Outbound == nil {
		return nil, errors.New("flowrelay: context, link and outbound are required")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if c.MaxUDPFlows < 0 {
		return nil, errors.New("flowrelay: MaxUDPFlows must be nonnegative")
	}
	// ForwardUDP also sees this session's policy when invoked by a custom handler.
	ctx, cancel := context.WithCancel(context.WithValue(parent, udpIdleTimeoutsKey{}, c.udpIdleTimeouts))
	s := &Session{ctx: ctx, cancel: cancel, link: c.Link, outbound: c.Outbound, serveTCP: c.ServeTCP, serveUDP: c.ServeUDP, onError: c.OnError}
	s.maxUDPFlows = c.MaxUDPFlows
	if s.maxUDPFlows == 0 {
		s.maxUDPFlows = DefaultMaxUDPFlows
	}
	if s.serveTCP == nil {
		s.serveTCP = func(ctx context.Context, g adapter.TCPConn, r net.Conn) error { return RelayTCP(ctx, g, r) }
	}
	if s.serveUDP == nil {
		s.serveUDP = ForwardUDP
	}
	var policy core.DeferredTCPConfig
	if c.DeferredTCP != nil {
		policy = *c.DeferredTCP
	}
	policy.Context = ctx
	cfg := core.Config{LinkEndpoint: c.Link, TransportHandler: s, RejectIPv6: c.RejectIPv6, DeferredTCP: &policy}
	st, err := core.Open(&cfg)
	if err != nil {
		cancel()
		return nil, err
	}
	s.stack = st
	s.linkFailure = make(chan error, 1)
	go s.watchLink()
	return s, nil
}

// LinkFailure delivers at most one terminal device error to the session owner.
// The channel closes when shutdown starts. Intentional shutdown sends no error.
// The owner decides when to close or replace the failed session.
func (s *Session) LinkFailure() <-chan error { return s.linkFailure }

func (s *Session) watchLink() {
	if link, ok := s.link.(interface{ LinkFailure() <-chan error }); ok {
		select {
		case err := <-link.LinkFailure():
			s.mu.Lock()
			if err != nil && !s.closing && s.ctx.Err() == nil {
				s.linkFailure <- err
			}
			s.mu.Unlock()
		case <-s.ctx.Done():
		}
	}
	<-s.ctx.Done()
	s.Close()
}

// SetOutbound atomically changes future dials. Existing connections, in-flight
// dials and the failed SYN cache retain their current behavior.
func (s *Session) SetOutbound(next Outbound) error {
	if next == nil {
		return errors.New("flowrelay: nil outbound")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.ctx.Err() != nil {
		return net.ErrClosed
	}
	s.outbound = next
	return nil
}

func (s *Session) begin() (Outbound, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.ctx.Err() != nil {
		return nil, false
	}
	s.workers.Add(1)
	return s.outbound, true
}

// DialGuestTCP connects to a VM service through this session's link using
// gatewayIP as the source. The caller owns the connection. ctx controls only
// the handshake; closing the session interrupts pending dials and open sockets.
func (s *Session) DialGuestTCP(ctx context.Context, gatewayIP netip.Addr, target netip.AddrPort) (net.Conn, error) {
	if _, ok := s.begin(); !ok {
		return nil, net.ErrClosed
	}
	defer s.workers.Done()
	return s.stack.DialGuestTCP(ctx, gatewayIP, target)
}

// DialGuestUDP opens a connected UDP socket to target through this session's
// link using gatewayIP as the source. Each Write or Read handles one datagram.
// ctx controls setup. The caller controls I/O deadlines and closes the socket.
// It counts toward MaxUDPFlows until the caller or session closes it.
func (s *Session) DialGuestUDP(ctx context.Context, gatewayIP netip.Addr, target netip.AddrPort) (net.Conn, error) {
	if _, err := s.beginUDP(); err != nil {
		return nil, err
	}
	conn, err := s.stack.DialGuestUDP(ctx, gatewayIP, target)
	if err != nil {
		s.endUDP()
		return nil, err
	}

	closeConn := sync.OnceValue(func() error {
		defer s.endUDP()
		return conn.Close()
	})
	stopWatch := context.AfterFunc(s.ctx, func() { closeConn() })
	return &sessionUDPConn{Conn: conn, close: func() error {
		stopWatch()
		return closeConn()
	}}, nil
}

type sessionUDPConn struct {
	net.Conn
	close func() error
}

func (c *sessionUDPConn) Close() error { return c.close() }

func (s *Session) report(err error) {
	if err != nil && s.ctx.Err() == nil && s.onError != nil {
		s.onError(err)
	}
}

func addresses(id stack.TransportEndpointID) (src, dst netip.AddrPort) {
	srcIP, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dstIP, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(srcIP.Unmap(), id.RemotePort), netip.AddrPortFrom(dstIP.Unmap(), id.LocalPort)
}

// DialTCP implements the remote-first handshake hook used by core.
func (s *Session) DialTCP(ctx context.Context, id stack.TransportEndpointID) (net.Conn, error) {
	out, ok := s.begin()
	if !ok {
		return nil, net.ErrClosed
	}
	defer s.workers.Done()
	src, dst := addresses(id)
	conn, err := out.DialTCP(ctx, src, dst)
	s.report(err)
	return conn, err
}

// HandleTCP implements the early-handshake path.
func (s *Session) HandleTCP(guest adapter.TCPConn) {
	out, ok := s.begin()
	if !ok {
		guest.Close()
		return
	}
	go func() {
		defer s.workers.Done()
		defer guest.Close()
		src, dst := addresses(guest.ID())
		remote, err := out.DialTCP(s.ctx, src, dst)
		if err != nil {
			if remote != nil {
				remote.Close()
			}
			s.report(err)
			return
		}
		if remote == nil {
			s.report(errors.New("flowrelay: outbound returned nil TCP connection"))
			return
		}
		s.runTCP(guest, remote)
	}()
}

// HandleTCPConnected receives a pair after a remote-first handshake.
func (s *Session) HandleTCPConnected(guest adapter.TCPConn, remote net.Conn) {
	_, ok := s.begin()
	if !ok {
		guest.Close()
		remote.Close()
		return
	}
	go func() {
		defer s.workers.Done()
		defer guest.Close()
		s.runTCP(guest, remote)
	}()
}

func (s *Session) runTCP(guest adapter.TCPConn, remote net.Conn) {
	defer remote.Close()
	stop := context.AfterFunc(s.ctx, func() { guest.Close(); remote.Close() })
	defer stop()
	s.report(s.serveTCP(s.ctx, guest, remote))
}

// HandleUDP hands the association to its selected outbound for its full lifetime.
func (s *Session) HandleUDP(guest adapter.UDPConn) {
	out, err := s.beginUDP()
	if err != nil {
		guest.Close()
		return
	}
	go func() {
		defer s.endUDP()
		defer guest.Close()
		stop := context.AfterFunc(s.ctx, func() { guest.Close() })
		defer stop()
		s.report(s.serveUDP(s.ctx, guest, out))
	}()
}

// Close waits for the session to stop. Call it from the owner, outside flow callbacks.
func (s *Session) Close() { _ = s.CloseWithReset(nil) }

// CloseWithReset supports VM upstream replacement. The owner must pause ingress
// and stop the normal link writer first. flush synchronously drains the link's
// pending packets onto the guest network before shutdown. Once shutdown begins
// it always completes, including if writing resets fails.
func (s *Session) CloseWithReset(flush func() error) error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closing = true
		close(s.linkFailure)
		s.mu.Unlock()
		if flush != nil {
			s.closeErr = flush()
			for _, ep := range s.stack.RegisteredEndpoints() {
				if conn, ok := ep.(*tcp.Endpoint); ok {
					conn.Abort()
					if err := flush(); err != nil {
						s.closeErr = errors.Join(s.closeErr, err)
						break
					}
				}
			}
		}
		s.cancel()
		s.link.Close()
		s.stack.Close()
		s.stack.WaitHandlers()
		s.workers.Wait()
		s.stack.Stack.Wait()
	})
	return s.closeErr
}
