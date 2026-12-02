// Package core connects an IP link to gVisor transport endpoints. A stack and its
// flow state belong to one instance. Devices and outbound proxies are supplied by callers.
package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Config configures one transparent forwarding stack.
type Config struct {
	LinkEndpoint     stack.LinkEndpoint
	TransportHandler adapter.TransportHandler
	// DeferredTCP defaults to waiting for an upstream connection and requires
	// a TransportHandler implementing adapter.TCPConnector. Set Disabled to
	// use local-first handshakes with a plain TransportHandler.
	DeferredTCP *DeferredTCPConfig
	// RejectIPv6 rejects IPv6 TCP with RST and UDP with ICMP administratively
	// prohibited after extension processing and reassembly, before any outbound dial.
	RejectIPv6 bool
}

// Engine owns all forwarding callbacks for one gVisor stack.
type Engine struct {
	*stack.Stack
	nic        tcpip.NICID
	shutdown   context.Context
	stopGuest  context.CancelFunc
	cancel     context.CancelFunc
	mu         sync.Mutex
	closing    bool
	workers    sync.WaitGroup
	closeOnce  sync.Once
	rejectIPv6 bool
}

func (e *Engine) enter() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closing {
		return false
	}
	e.workers.Add(1)
	return true
}

// Close stops admission, cancels remote-first dials and aborts registered endpoints.
// Unblock reads and writes on the underlying device before calling Close.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closing = true
		e.mu.Unlock()
		e.stopGuest()
		if e.cancel != nil {
			e.cancel()
		}
		e.Stack.Close()
	})
}

// WaitHandlers joins callbacks admitted before Close. A TCP request may have
// passed admission and still be registering its gVisor endpoint when Stack.Close
// takes its snapshot. Abort such late endpoints as well, so a missing final ACK
// cannot leave CreateEndpoint waiting for the handshake retransmission timeout.
func (e *Engine) WaitHandlers() {
	done := make(chan struct{})
	go func() { e.workers.Wait(); close(done) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			for _, ep := range e.RegisteredEndpoints() {
				ep.Abort()
			}
		}
	}
}

// Wait follows Close and joins forwarding callbacks before gVisor's own workers.
func (e *Engine) Wait() {
	e.WaitHandlers()
	e.Stack.Wait()
}

// CreateStack creates an independent IP forwarding engine.
func CreateStack(cfg *Config) (*Engine, error) { return Open(cfg) }

// Open installs handlers and binds the link. The owner must unblock device I/O
// and call Close and Wait at shutdown. The link must tolerate repeated Close.
func Open(cfg *Config) (_ *Engine, err error) {
	if cfg == nil || cfg.LinkEndpoint == nil || cfg.TransportHandler == nil {
		return nil, errors.New("flowrelay: link and transport handler are required")
	}
	deferred, err := cfg.DeferredTCP.settings()
	if err != nil {
		return nil, err
	}
	var connector adapter.TCPConnector
	if !deferred.Disabled {
		var ok bool
		connector, ok = cfg.TransportHandler.(adapter.TCPConnector)
		if !ok {
			return nil, errors.New("flowrelay: deferred TCP requires a TCPConnector; set DeferredTCP.Disabled for local-first handshakes")
		}
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	shutdown, stopGuest := context.WithCancel(context.Background())
	e := &Engine{Stack: s, nic: s.NextNICID(), shutdown: shutdown, stopGuest: stopGuest, rejectIPv6: cfg.RejectIPv6}
	if connector != nil {
		deferred.Context, e.cancel = context.WithCancel(deferred.Context)
	}
	defer func() {
		if err != nil {
			e.Close()
			e.Wait()
		}
	}()
	if err := configureProtocols(s); err != nil {
		return nil, err
	}
	if connector == nil {
		err = withTCPHandler(e, cfg.TransportHandler)
	} else {
		err = withDeferredTCPHandler(e, connector, deferred)
	}
	if err != nil {
		return nil, err
	}
	if err := withUDPHandler(e, cfg.TransportHandler); err != nil {
		return nil, err
	}
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, func(_ stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		return replyToPing(s, pkt)
	})
	nic := e.nic
	if e := s.CreateNICWithOptions(nic, cfg.LinkEndpoint, stack.NICOptions{Disabled: true}); e != nil {
		return nil, fmt.Errorf("create NIC: %s", e)
	}
	// Accept packets addressed to any destination and reply using that destination as source.
	if e := s.SetPromiscuousMode(nic, true); e != nil {
		return nil, fmt.Errorf("enable promiscuous mode: %s", e)
	}
	if e := s.SetSpoofing(nic, true); e != nil {
		return nil, fmt.Errorf("enable spoofing: %s", e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}, {Destination: header.IPv6EmptySubnet, NIC: nic}})
	if e := s.EnableNIC(nic); e != nil {
		return nil, fmt.Errorf("enable NIC: %s", e)
	}
	return e, nil
}

func configureProtocols(s *stack.Stack) error {
	// tcp.NewProtocol supplies Reno, SACK and RACK. Keep the receive window
	// fixed for proxy connections; use gVisor defaults for the buffer ranges.
	window := tcpip.TCPModerateReceiveBufferOption(false)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &window); err != nil {
		return fmt.Errorf("configure receive window: %s", err)
	}
	for _, family := range []tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber, ipv6.ProtocolNumber} {
		if err := s.SetForwardingDefaultAndAllNICs(family, true); err != nil {
			return fmt.Errorf("enable forwarding for %v: %s", family, err)
		}
	}
	s.SetICMPLimit(1000)
	s.SetICMPBurst(50)
	return nil
}
