package core

import (
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type datagramFlow struct {
	*gonet.UDPConn
	tuple stack.TransportEndpointID
}

func (f *datagramFlow) ID() stack.TransportEndpointID { return f.tuple }

func withUDPHandler(engine *Engine, h adapter.TransportHandler) error {
	accept := udp.NewForwarder(engine.Stack, func(request *udp.ForwarderRequest) bool {
		if !engine.enter() {
			// Returning false releases the forwarder's packet reference.
			return false
		}
		defer engine.workers.Done()
		var ready waiter.Queue
		ep, err := request.CreateEndpoint(&ready)
		if err != nil {
			return false
		}
		h.HandleUDP(&datagramFlow{UDPConn: gonet.NewUDPConn(&ready, ep), tuple: request.ID()})
		return true
	})
	return engine.listen(udp.ProtocolNumber, accept.HandlePacket)
}
