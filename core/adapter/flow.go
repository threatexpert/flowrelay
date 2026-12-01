// Package adapter describes the connections a FlowRelay link delivers to its application.
package adapter

import (
	"context"
	"net"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TCPConn retains the guest and destination addresses of a TCP stream.
// Abort terminates the stream immediately.
type TCPConn interface {
	net.Conn
	ID() stack.TransportEndpointID
	Abort()
}

// UDPConn represents bidirectional datagrams for a single address and port pair
// at each end. RemoteAddress in ID identifies the guest.
type UDPConn interface {
	net.Conn
	net.PacketConn
	ID() stack.TransportEndpointID
}

// TransportHandler takes ownership of each connection. Its callbacks must
// return promptly so the stack can continue receiving packets.
type TransportHandler interface {
	HandleTCP(TCPConn)
	HandleUDP(UDPConn)
}

// TCPConnector allows the stack to delay the guest handshake until DialTCP
// succeeds. HandleTCPConnected takes ownership of both ends of the relay.
type TCPConnector interface {
	DialTCP(context.Context, stack.TransportEndpointID) (net.Conn, error)
	HandleTCPConnected(TCPConn, net.Conn)
}
