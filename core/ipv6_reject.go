package core

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Install the policy at transport delivery, where gVisor has already processed
// extension headers and reassembled fragments, but no guest flow has opened.
func (s *Engine) listen(protocol tcpip.TransportProtocolNumber, next func(stack.TransportEndpointID, *stack.PacketBuffer) bool) error {
	transport := s.TransportProtocolInstance(protocol)
	if transport == nil {
		return fmt.Errorf("transport protocol %d unavailable", protocol)
	}
	var rejector stack.RejectIPv6WithHandler
	if s.rejectIPv6 && protocol == header.UDPProtocolNumber {
		var ok bool
		rejector, ok = s.NetworkProtocolInstance(header.IPv6ProtocolNumber).(stack.RejectIPv6WithHandler)
		if !ok {
			return fmt.Errorf("IPv6 protocol does not support ICMP rejection")
		}
	}
	s.SetTransportProtocolHandler(protocol, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		reject := s.rejectIPv6 && pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber
		switch protocol {
		case header.UDPProtocolNumber:
			// UDP's default disposition validates length and checksum without
			// transmitting a packet. Do this before opening an association.
			if transport.HandleUnknownDestinationPacket(id, pkt) != stack.UnknownDestinationPacketUnhandled {
				return true
			}
			if reject {
				_ = rejector.SendRejectionError(pkt, stack.RejectIPv6WithICMPAdminProhibited, stack.Input)
				return true
			}
		case header.TCPProtocolNumber:
			if reject {
				// Declining a unicast segment invokes gVisor TCP's closed-port
				// path, with checksum, RST suppression and sequence checks.
				return id.RemoteAddress == header.IPv6Any || id.LocalAddress == header.IPv6Any ||
					header.IsV6MulticastAddress(id.RemoteAddress) || header.IsV6MulticastAddress(id.LocalAddress) ||
					pkt.PktType == tcpip.PacketMulticast || pkt.PktType == tcpip.PacketBroadcast
			}
		}
		return next(id, pkt)
	})
	return nil
}
