package core

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestRefusalWindowIsFIFOWithFixedLifetime(t *testing.T) {
	history := refusals{ttl: 5 * time.Second, limit: 2, known: make(map[synIdentity]struct{})}
	t0 := time.Unix(300, 0)
	first := synIdentity{sequence: 1}
	second := synIdentity{sequence: 2}
	third := synIdentity{tuple: stack.TransportEndpointID{RemotePort: 80}, sequence: 1}
	history.record(first, t0)
	history.record(second, t0.Add(time.Second))
	history.record(first, t0.Add(2*time.Second))
	history.record(third, t0.Add(3*time.Second))
	if history.contains(first, t0.Add(3*time.Second)) || !history.contains(second, t0.Add(3*time.Second)) {
		t.Fatal("a duplicate changed FIFO eviction order")
	}
	if history.contains(second, t0.Add(6*time.Second)) || !history.contains(third, t0.Add(6*time.Second)) {
		t.Fatal("a refusal outlived its TTL or expired too early")
	}
	if history.contains(third, t0.Add(8*time.Second)) || len(history.known) != 0 || history.order.Len() != 0 {
		t.Fatal("expired refusals were retained")
	}
}

type synTestDial func(context.Context, stack.TransportEndpointID) (net.Conn, error)

func (d synTestDial) DialTCP(ctx context.Context, id stack.TransportEndpointID) (net.Conn, error) {
	return d(ctx, id)
}
func (synTestDial) HandleTCP(c adapter.TCPConn)                       { c.Close() }
func (synTestDial) HandleUDP(c adapter.UDPConn)                       { c.Close() }
func (synTestDial) HandleTCPConnected(c adapter.TCPConn, up net.Conn) { c.Close(); up.Close() }

type observedTCP struct {
	port  uint16
	ack   uint32
	flags header.TCPFlags
}
type synTestLink struct {
	*channel.Endpoint
	write func(observedTCP)
}

func (l *synTestLink) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, p := range list.AsSlice() {
		if p.TransportProtocolNumber == header.TCPProtocolNumber {
			h := header.TCP(p.TransportHeader().Slice())
			l.write(observedTCP{h.DestinationPort(), h.AckNumber(), h.Flags()})
		}
	}
	return l.Endpoint.WritePackets(list)
}

func (l *synTestLink) syn(port uint16, sequence uint32) {
	src := tcpip.AddrFrom4([4]byte{192, 0, 2, 21})
	dst := tcpip.AddrFrom4([4]byte{198, 51, 100, 99})
	data := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(data)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(data)), TTL: 48, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	h := header.TCP(data[header.IPv4MinimumSize:])
	h.Encode(&header.TCPFields{SrcPort: port, DstPort: 443, SeqNum: sequence, Flags: header.TCPFlagSyn, DataOffset: header.TCPMinimumSize, WindowSize: 8192})
	h.SetChecksum(^h.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, header.TCPMinimumSize)))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	defer pkt.DecRef()
	l.InjectInbound(header.IPv4ProtocolNumber, pkt)
}

func awaitSegment(t *testing.T, writes <-chan observedTCP) observedTCP {
	t.Helper()
	select {
	case got := <-writes:
		return got
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a TCP segment")
		return observedTCP{}
	}
}

func TestBlockedResetSerializesTupleAndKeepsNewestAttempt(t *testing.T) {
	const slowPort = 13131
	const otherPort = 28282
	writes := make(chan observedTCP, 12)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var first atomic.Bool
	l := &synTestLink{Endpoint: channel.New(12, 1500, ""), write: func(out observedTCP) {
		block := out.port == slowPort && first.CompareAndSwap(false, true)
		writes <- out
		if block {
			<-release
		}
	}}
	var calls atomic.Int32
	d := synTestDial(func(context.Context, stack.TransportEndpointID) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("upstream refused")
	})
	e, err := Open(&Config{LinkEndpoint: l, DeferredTCP: &DeferredTCPConfig{}, TransportHandler: d})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unblock(); e.Close(); e.Wait() })
	l.syn(slowPort, 100)
	got := awaitSegment(t, writes)
	if got.port != slowPort || got.ack != 101 || got.flags != header.TCPFlagAck|header.TCPFlagRst {
		t.Fatalf("first reset = %+v", got)
	}
	go func() {
		l.syn(slowPort, 100)
		l.syn(slowPort, 200)
		l.syn(slowPort, 100)
		l.syn(otherPort, 50)
	}()
	got = awaitSegment(t, writes)
	if got.port != otherPort || got.ack != 51 {
		t.Fatalf("while first write was blocked, got %+v", got)
	}
	unblock()
	got = awaitSegment(t, writes)
	if got.port != slowPort || got.ack != 201 {
		t.Fatalf("replay = %+v", got)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("upstream dials = %d, want 3", got)
	}
}

func TestSessionCancelDuringClientHandshakeClosesUpstream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, peer := net.Pipe()
	defer peer.Close()
	writes := make(chan observedTCP, 12)
	l := &synTestLink{Endpoint: channel.New(12, 1500, ""), write: func(out observedTCP) { writes <- out }}
	d := synTestDial(func(context.Context, stack.TransportEndpointID) (net.Conn, error) { return up, nil })
	e, err := Open(&Config{LinkEndpoint: l, DeferredTCP: &DeferredTCPConfig{Context: ctx}, TransportHandler: d})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(); e.Wait() })
	l.syn(12111, 726)
	got := awaitSegment(t, writes)
	if got.flags != header.TCPFlagSyn|header.TCPFlagAck || got.ack != 727 {
		t.Fatalf("before cancellation got %+v", got)
	}
	cancel()
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("upstream read after cancellation = %v, want EOF", err)
	}
	joined := make(chan struct{})
	go func() { e.workers.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("client handshake still running after cancellation")
	}
}

func TestSYNACKWaitsForUpstreamDial(t *testing.T) {
	writes := make(chan observedTCP, 12)
	link := &synTestLink{Endpoint: channel.New(12, 1500, ""), write: func(pkt observedTCP) { writes <- pkt }}
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	up, peer := net.Pipe()
	defer peer.Close()
	defer up.Close()
	var dials atomic.Int32
	dial := synTestDial(func(ctx context.Context, _ stack.TransportEndpointID) (net.Conn, error) {
		dials.Add(1)
		started <- struct{}{}
		select {
		case <-release:
			return up, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	e, err := Open(&Config{LinkEndpoint: link, DeferredTCP: &DeferredTCPConfig{}, TransportHandler: dial})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(); e.Wait() })
	link.syn(6100, 933)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("outbound dial did not start")
	}
	link.syn(6100, 933)
	select {
	case got := <-writes:
		t.Fatalf("segment during upstream dial = %+v", got)
	case <-started:
		t.Fatal("a duplicate SYN started another dial")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	got := awaitSegment(t, writes)
	if got.flags != header.TCPFlagSyn|header.TCPFlagAck || got.ack != 934 || dials.Load() != 1 {
		t.Fatalf("after opening the dial gate: segment = %+v, dials = %d", got, dials.Load())
	}
}

func TestSYNRetryAfterDialCancellationAndTimeout(t *testing.T) {
	writes := make(chan observedTCP, 12)
	link := &synTestLink{Endpoint: channel.New(12, 1500, ""), write: func(pkt observedTCP) { writes <- pkt }}
	var dials atomic.Int32
	dial := synTestDial(func(context.Context, stack.TransportEndpointID) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return nil, errors.Join(errors.New("route switched"), context.Canceled)
		}
		return nil, context.DeadlineExceeded
	})
	e, err := Open(&Config{LinkEndpoint: link, DeferredTCP: &DeferredTCPConfig{}, TransportHandler: dial})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(); e.Wait() })
	for _, step := range []struct {
		sequence  uint32
		wantDials int32
	}{{300, 1}, {300, 2}, {300, 2}, {301, 3}, {300, 3}} {
		link.syn(7180, step.sequence)
		got := awaitSegment(t, writes)
		if got.flags != header.TCPFlagRst|header.TCPFlagAck || got.ack != step.sequence+1 || dials.Load() != step.wantDials {
			t.Fatalf("SYN %d: reply = %+v, dials = %d, want %d", step.sequence, got, dials.Load(), step.wantDials)
		}
	}
}
