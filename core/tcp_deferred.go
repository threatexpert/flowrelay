package core

import (
	"context"
	"errors"
	"net"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func (g *deferredListener) accept(request *tcp.ForwarderRequest) {
	defer g.engine.workers.Done()
	id := request.ID()
	g.mu.Lock()
	slot := g.slots[id]
	cached := g.refused.contains(slot.syn, time.Now())
	g.mu.Unlock()
	if cached || g.ctx.Err() != nil {
		g.reset(request, slot, false)
		return
	}

	upstream, err := g.connector.DialTCP(g.ctx, id)
	if err != nil || upstream == nil || g.ctx.Err() != nil {
		if upstream != nil {
			upstream.Close()
		}
		// A dial deadline can describe an unreachable upstream. A canceled
		// attempt or a session deadline conveys no such information.
		remember := g.ctx.Err() == nil && !errors.Is(err, context.Canceled)
		g.reset(request, slot, remember)
		return
	}

	stream := g.clientHandshake(request, slot, upstream)
	if stream == nil {
		g.reset(request, slot, false)
		return
	}
	request.Complete(false)
	g.mu.Lock()
	delete(g.slots, id)
	g.mu.Unlock()
	if g.ctx.Err() != nil {
		stream.Abort()
		upstream.Close()
		return
	}
	g.connector.HandleTCPConnected(stream, upstream)
}

// The forwarder's CreateEndpoint waits for the client's ACK. Its endpoint
// becomes visible in the stack before CreateEndpoint returns. On cancellation,
// keep the tuple reserved and interrupt registration even if it races the cancel.
func (g *deferredListener) clientHandshake(request *tcp.ForwarderRequest, slot *synSlot, upstream net.Conn) *clientStream {
	established := make(chan *clientStream, 1)
	go func() { established <- establishClient(request) }()
	select {
	case stream := <-established:
		if stream == nil {
			upstream.Close()
		}
		return stream
	case <-g.ctx.Done():
	}
	upstream.Close()
	retry := time.NewTicker(5 * time.Millisecond)
	defer retry.Stop()
	for {
		if partial := g.engine.FindTransportEndpoint(slot.protocol, tcp.ProtocolNumber, slot.syn.tuple, slot.nic); partial != nil {
			partial.Abort()
		}
		select {
		case stream := <-established:
			if stream != nil {
				stream.Abort()
			}
			return nil
		case <-retry.C:
		}
	}
}
