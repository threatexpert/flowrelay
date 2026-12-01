//go:build darwin || windows

package device

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type retainingReceiver struct {
	packets chan *stack.PacketBuffer
}

func (d retainingReceiver) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.packets <- pkt.IncRef()
}

func (retainingReceiver) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func TestNativeReadPreservesRetainedPackets(t *testing.T) {
	native := newMemoryTUN()
	dev, err := newNativeDevice(native)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { dev.Close(); dev.Wait() }()
	d := retainingReceiver{make(chan *stack.PacketBuffer, 1)}
	dev.Attach(d)
	// A stack consumer keeps the first packet alive past a shorter second read.
	want := [][]byte{bytes.Repeat([]byte{0x45}, 512), bytes.Repeat([]byte{0x60}, 64)}
	var received []*stack.PacketBuffer
	for _, payload := range want {
		native.input <- payload
		select {
		case pkt := <-d.packets:
			defer pkt.DecRef()
			received = append(received, pkt)
		case <-time.After(2 * time.Second):
			t.Fatal("missing inbound packet")
		}
	}
	for i, pkt := range received {
		data := pkt.ToView()
		equal := bytes.Equal(data.AsSlice(), want[i])
		data.Release()
		if !equal {
			t.Fatalf("retained packet %d changed after the next read", i)
		}
	}
}

type replayTUN struct {
	*memoryTUN
	payload   []byte
	remaining int
}

func (t *replayTUN) Read(packets [][]byte, sizes []int, offset int) (int, error) {
	if t.remaining == 0 {
		return 0, io.EOF
	}
	t.remaining--
	sizes[0] = copy(packets[0][offset:], t.payload)
	return 1, nil
}

// copiedReadLoop models the pinned fork's allocate-read-copy ingress path.
func copiedReadLoop(d *nativeDevice) {
	packets := make([][]byte, 1)
	sizes := make([]int, 1)
	for {
		packets[0] = make([]byte, nativeOffset+d.mtu)
		n, err := d.tun.Read(packets, sizes, nativeOffset)
		if err != nil {
			return
		}
		if n == 0 || sizes[0] < 1 || sizes[0] > d.mtu {
			continue
		}
		payload := packets[0][nativeOffset : nativeOffset+sizes[0]]
		proto := header.IPv4ProtocolNumber
		switch header.IPVersion(payload) {
		case header.IPv4Version:
		case header.IPv6Version:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(payload)})
		d.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

type discardReceiver struct{}

func (discardReceiver) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}
func (discardReceiver) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)    {}

func BenchmarkNativeIngress(b *testing.B) {
	for _, size := range []int{64, 512, 1400} {
		for _, impl := range []struct {
			name string
			read func(*nativeDevice)
		}{{"copy", copiedReadLoop}, {"owned", (*nativeDevice).readLoop}} {
			b.Run(fmt.Sprintf("%d/%s", size, impl.name), func(b *testing.B) {
				t := &replayTUN{memoryTUN: newMemoryTUN(), payload: bytes.Repeat([]byte{0x45}, size), remaining: b.N}
				dev, err := newNativeDevice(t)
				if err != nil {
					b.Fatal(err)
				}
				defer dev.Close()
				dev.Endpoint.Attach(discardReceiver{})
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				impl.read(dev)
				b.StopTimer()
			})
		}
	}
}
