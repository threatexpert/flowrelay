package core

import (
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// gVisor answers echo requests for configured IPv4 addresses itself. For a
// destination accepted in promiscuous mode it leaves the reply to the handler.
func replyToPing(s *stack.Stack, pkt *stack.PacketBuffer) bool {
	if pkt.NetworkProtocolNumber != header.IPv4ProtocolNumber {
		return false
	}
	req := header.ICMPv4(pkt.TransportHeader().Slice())
	if len(req) < header.ICMPv4MinimumSize || req.Type() != header.ICMPv4Echo {
		return false
	}
	payloadSum := pkt.Data().Checksum()
	if req.Code() != 0 || checksum.Checksum(req, payloadSum) != 0xffff {
		return true
	}
	if !pkt.NetworkPacketInfo.LocalAddressTemporary {
		return false
	}
	ip := pkt.Network()
	guest, target := ip.SourceAddress(), ip.DestinationAddress()
	if pkt.NetworkPacketInfo.LocalAddressBroadcast || guest == header.IPv4Any ||
		target == header.IPv4Any || guest == header.IPv4Broadcast || target == header.IPv4Broadcast ||
		header.IsV4MulticastAddress(guest) || header.IsV4MulticastAddress(target) {
		return true
	}
	route, err := s.FindRoute(pkt.NICID, target, guest, header.IPv4ProtocolNumber, false)
	if err != nil {
		return true
	}
	defer route.Release()

	reply := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: int(route.MaxHeaderLength()) + len(req),
		Payload:            pkt.Data().ToBuffer(),
	})
	defer reply.DecRef()
	reply.TransportProtocolNumber = header.ICMPv4ProtocolNumber
	echo := header.ICMPv4(reply.TransportHeader().Push(len(req)))
	copy(echo, req)
	echo.SetType(header.ICMPv4EchoReply)
	echo.SetChecksum(header.ICMPv4Checksum(echo, payloadSum))
	_ = route.WritePacket(stack.NetworkHeaderParams{Protocol: header.ICMPv4ProtocolNumber, TTL: route.DefaultTTL()}, reply)
	return true
}
