package core

import (
	"context"
	"sync"
	"time"

	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type synSlot struct {
	syn          synIdentity
	protocol     tcpip.NetworkProtocolNumber
	nic          tcpip.NICID
	sendingReset bool
	replay       *stack.PacketBuffer
}

// During a reset, keep one retry for this tuple. A new connection attempt
// takes precedence over a retransmission of the attempt being reset.
func (slot *synSlot) queue(pkt *stack.PacketBuffer, sequence uint32) {
	if slot.replay != nil {
		if sequence == slot.syn.sequence {
			return
		}
		slot.replay.DecRef()
	}
	slot.replay = pkt.Clone()
}

type deferredListener struct {
	engine    *Engine
	ctx       context.Context
	connector adapter.TCPConnector
	listener  *tcp.Forwarder

	mu      sync.Mutex
	slots   map[stack.TransportEndpointID]*synSlot
	refused refusals
}

func withDeferredTCPHandler(e *Engine, connector adapter.TCPConnector, cfg DeferredTCPConfig) error {
	g := &deferredListener{
		engine: e, ctx: cfg.Context, connector: connector,
		slots:   make(map[stack.TransportEndpointID]*synSlot),
		refused: refusals{ttl: cfg.FailureCacheTTL, limit: cfg.FailureCacheCapacity, known: make(map[synIdentity]struct{})},
	}
	g.listener = tcpListener(e.Stack, g.accept)
	return e.listen(tcp.ProtocolNumber, g.receive)
}

func (g *deferredListener) receive(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	h := header.TCP(pkt.TransportHeader().Slice())
	if len(h) < header.TCPMinimumSize || h.Flags()&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst|header.TCPFlagFin) != header.TCPFlagSyn {
		return false
	}
	// Validate before a retransmission can replace the pending packet.
	_, checksumOK, valid := header.TCPValid(h, pkt.Data().Checksum, uint16(pkt.Data().Size()), id.RemoteAddress, id.LocalAddress, pkt.RXChecksumValidated)
	if !valid || !checksumOK {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return true
	}
	if slot := g.slots[id]; slot != nil {
		if slot.sendingReset {
			slot.queue(pkt, h.SequenceNumber())
		}
		return true
	}
	if len(g.slots) >= pendingTCPRequests {
		g.engine.Stats().TCP.ForwardMaxInFlightDrop.Increment()
		return true
	}
	return g.start(id, pkt)
}

// Caller holds mu. HandlePacket validates the segment and schedules accept in
// gVisor's goroutine. The worker owns the admission until its callback returns.
func (g *deferredListener) start(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if !g.engine.enter() {
		return true
	}
	sequence := header.TCP(pkt.TransportHeader().Slice()).SequenceNumber()
	g.slots[id] = &synSlot{syn: synIdentity{tuple: id, sequence: sequence}, protocol: pkt.NetworkProtocolNumber, nic: pkt.NICID}
	if g.listener.HandlePacket(id, pkt) {
		return true
	}
	delete(g.slots, id)
	g.engine.workers.Done()
	return false
}

func (g *deferredListener) reset(request *tcp.ForwarderRequest, slot *synSlot, remember bool) {
	g.mu.Lock()
	slot.sendingReset = true
	if remember {
		g.refused.record(slot.syn, time.Now())
	}
	g.mu.Unlock()

	// The link can block. Keep this tuple reserved until its RST is delivered.
	request.Complete(true)

	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.slots, slot.syn.tuple)
	if next := slot.replay; next != nil {
		if g.ctx.Err() == nil {
			g.start(slot.syn.tuple, next)
		}
		next.DecRef()
	}
}
