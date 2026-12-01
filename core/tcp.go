package core

import (
	"time"

	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const pendingTCPRequests = 2048

type clientStream struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
	tuple    stack.TransportEndpointID
}

func (c *clientStream) ID() stack.TransportEndpointID { return c.tuple }

func (c *clientStream) Abort() { c.endpoint.Abort() }

func establishClient(request *tcp.ForwarderRequest) *clientStream {
	var events waiter.Queue
	socket, err := request.CreateEndpoint(&events)
	if err != nil {
		return nil
	}
	idle := tcpip.KeepaliveIdleOption(time.Minute)
	interval := tcpip.KeepaliveIntervalOption(30 * time.Second)
	if socket.SetSockOpt(&idle) != nil || socket.SetSockOpt(&interval) != nil ||
		socket.SetSockOptInt(tcpip.KeepaliveCountOption, 9) != nil {
		socket.Abort()
		return nil
	}
	socket.SocketOptions().SetKeepAlive(true)
	return &clientStream{TCPConn: gonet.NewTCPConn(&events, socket), endpoint: socket, tuple: request.ID()}
}

func tcpListener(s *stack.Stack, accept func(*tcp.ForwarderRequest)) *tcp.Forwarder {
	var window tcpip.TCPReceiveBufferSizeRangeOption
	s.TransportProtocolOption(tcp.ProtocolNumber, &window)
	return tcp.NewForwarder(s, window.Default, pendingTCPRequests, accept)
}

func withTCPHandler(e *Engine, handler adapter.TransportHandler) error {
	listener := tcpListener(e.Stack, func(request *tcp.ForwarderRequest) {
		if !e.enter() {
			request.Complete(false)
			return
		}
		defer e.workers.Done()
		stream := establishClient(request)
		request.Complete(stream == nil)
		if stream != nil {
			handler.HandleTCP(stream)
		}
	})
	return e.listen(tcp.ProtocolNumber, listener.HandlePacket)
}
