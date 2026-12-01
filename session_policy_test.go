package flowrelay_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/core"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type stalledProxy struct {
	dialed chan struct{}
	refuse chan struct{}
}

func (p *stalledProxy) DialTCP(ctx context.Context, _, _ netip.AddrPort) (net.Conn, error) {
	close(p.dialed)
	select {
	case <-p.refuse:
		return nil, errors.New("connection refused")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (*stalledProxy) DialUDP(context.Context, netip.AddrPort, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.New("unexpected UDP dial")
}

func injectClientSegment(link *channel.Endpoint, flags header.TCPFlags, seq, ack uint32) {
	src := tcpip.AddrFrom4([4]byte{192, 0, 2, 33})
	dst := tcpip.AddrFrom4([4]byte{198, 51, 100, 80})
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(b[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: 42000, DstPort: 443, SeqNum: seq, AckNum: ack, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 8192})
	tcp.SetChecksum(^tcp.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, header.TCPMinimumSize)))
	frame := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer frame.DecRef()
	link.InjectInbound(header.IPv4ProtocolNumber, frame)
}

func TestSessionTCPHandshakePolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     *core.DeferredTCPConfig
		firstReply header.TCPFlags
	}{
		{"default", nil, header.TCPFlagRst | header.TCPFlagAck},
		{"explicitly disabled", &core.DeferredTCPConfig{Disabled: true}, header.TCPFlagSyn | header.TCPFlagAck},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			link := channel.New(8, 1500, "")
			proxy := &stalledProxy{dialed: make(chan struct{}), refuse: make(chan struct{})}
			s, err := flowrelay.Start(ctx, flowrelay.Config{Link: link, Outbound: proxy, DeferredTCP: tc.policy})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			const isn = 140
			injectClientSegment(link, header.TCPFlagSyn, isn, 0)
			waitForDial := func() {
				t.Helper()
				select {
				case <-proxy.dialed:
				case <-ctx.Done():
					t.Fatal("upstream dial never started")
				}
			}
			if tc.policy == nil {
				waitForDial()
				if p := link.Read(); p != nil {
					p.DecRef()
					t.Fatal("sent a guest reply while the proxy handshake was pending")
				}
				close(proxy.refuse)
			}
			packet := link.ReadContext(ctx)
			if packet == nil {
				t.Fatal("missing guest TCP response")
			}
			defer packet.DecRef()
			segment := header.TCP(packet.TransportHeader().Slice())
			if len(segment) < header.TCPMinimumSize || segment.Flags() != tc.firstReply || segment.AckNumber() != isn+1 {
				t.Fatalf("unexpected first TCP response %x", []byte(segment))
			}
			if tc.policy != nil {
				select {
				case <-proxy.dialed:
					t.Fatal("dialed before the local handshake completed")
				default:
				}
				injectClientSegment(link, header.TCPFlagAck, isn+1, segment.SequenceNumber()+1)
				waitForDial()
				close(proxy.refuse)
			}
		})
	}
}
