//go:build darwin || windows

package device

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type memoryTUN struct {
	tun.Device
	input  chan []byte
	output chan []byte
	events chan tun.Event
	done   chan struct{}
	once   sync.Once
	mtuErr error
}

func newMemoryTUN() *memoryTUN {
	return &memoryTUN{
		input: make(chan []byte, 1), output: make(chan []byte, 1),
		events: make(chan tun.Event), done: make(chan struct{}),
	}
}

func (t *memoryTUN) MTU() (int, error)        { return 1400, t.mtuErr }
func (t *memoryTUN) Name() (string, error)    { return "test", nil }
func (t *memoryTUN) Events() <-chan tun.Event { return t.events }
func (t *memoryTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, io.EOF
	case packet := <-t.input:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	}
}
func (t *memoryTUN) Write(bufs [][]byte, offset int) (int, error) {
	data := bytes.Clone(bufs[0][offset:])
	select {
	case <-t.done:
		return 0, io.ErrClosedPipe
	case t.output <- data:
		return 1, nil
	}
}
func (t *memoryTUN) Close() error {
	t.once.Do(func() { close(t.done); close(t.events) })
	return nil
}

type readProbe struct {
	t       *testing.T
	packets chan []byte
}

func (d readProbe) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if proto != header.IPv6ProtocolNumber {
		d.t.Errorf("unexpected injected protocol %v", proto)
	}
	v := pkt.ToView()
	defer v.Release()
	d.packets <- bytes.Clone(v.AsSlice())
}

func (readProbe) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestNativeLinkRoundTripAndIdleDetach(t *testing.T) {
	native := newMemoryTUN()
	dev, err := newNativeDevice(native)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	probe := readProbe{t, make(chan []byte, 1)}
	dev.Attach(probe)
	payload := []byte{0x60, 1, 2, 3}
	native.input <- payload
	select {
	case got := <-probe.packets:
		if !bytes.Equal(got, payload) {
			t.Fatalf("inbound %x", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing inbound packet")
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
	pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
	var list stack.PacketBufferList
	list.PushBack(pkt)
	n, writeErr := dev.WritePackets(list)
	pkt.DecRef()
	if n != 1 || writeErr != nil {
		t.Fatalf("WritePackets = %d, %v", n, writeErr)
	}
	select {
	case got := <-native.output:
		if !bytes.Equal(got, payload) {
			t.Fatalf("outbound %x", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing outbound packet")
	}
	done := make(chan struct{})
	go func() { dev.Attach(nil); dev.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("removing an idle native link did not stop workers")
	}
}

func TestNativeOpenFailureReleasesTUN(t *testing.T) {
	native := newMemoryTUN()
	native.mtuErr = errors.New("MTU unavailable")
	_, err := newNativeDevice(native)
	if !errors.Is(err, native.mtuErr) {
		t.Fatalf("unexpected error %v", err)
	}
	select {
	case <-native.done:
	default:
		t.Fatal("initialization failure left the native TUN open")
	}
}
