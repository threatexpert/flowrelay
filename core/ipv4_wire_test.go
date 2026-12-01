package core_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/core"
	"github.com/threatexpert/flowrelay/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type ipv4Flows chan adapter.UDPConn

func (h ipv4Flows) HandleTCP(c adapter.TCPConn) { c.Abort() }
func (h ipv4Flows) HandleUDP(c adapter.UDPConn) { h <- c }

func injectIPv4(link *channel.Endpoint, protocol byte, payload []byte) {
	frame := make([]byte, 20, 20+len(payload))
	frame[0], frame[8], frame[9] = 0x45, 64, protocol
	binary.BigEndian.PutUint16(frame[2:4], uint16(20+len(payload)))
	copy(frame[12:16], []byte{192, 0, 2, 9})
	copy(frame[16:20], []byte{198, 51, 100, 23})
	binary.BigEndian.PutUint16(frame[10:12], ^checksum.Checksum(frame, 0))
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append(frame, payload...))})
	defer pkt.DecRef()
	link.InjectInbound(header.IPv4ProtocolNumber, pkt)
}

func ipv4Reply(t *testing.T, link *channel.Endpoint, protocol byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pkt := link.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("no IPv4 response")
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	ip := view.AsSlice()
	if len(ip) < 20 || ip[0] != 0x45 || ip[9] != protocol || checksum.Checksum(ip[:20], 0) != 0xffff ||
		!bytes.Equal(ip[12:20], []byte{198, 51, 100, 23, 192, 0, 2, 9}) {
		t.Fatalf("incorrect IPv4 response header: %x", ip)
	}
	return bytes.Clone(ip[20:])
}

func TestIPv4TransparentEcho(t *testing.T) {
	link := channel.New(8, 1500, "")
	engine, err := core.Open(&core.Config{LinkEndpoint: link, DeferredTCP: &core.DeferredTCPConfig{Disabled: true}, TransportHandler: make(ipv4Flows, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { link.Close(); engine.Close(); engine.Wait() })

	request := append([]byte{8, 0, 0, 0, 0xd3, 0x1b, 0x01, 0x23}, []byte("uneven-length")...)
	binary.BigEndian.PutUint16(request[2:4], ^checksum.Checksum(request, 0))
	damaged := bytes.Clone(request)
	damaged[len(damaged)-1] ^= 0xff
	injectIPv4(link, 1, damaged)
	injectIPv4(link, 1, request)

	reply := ipv4Reply(t, link, 1)
	if len(reply) != len(request) || reply[0] != 0 || reply[1] != 0 ||
		!bytes.Equal(reply[4:], request[4:]) || checksum.Checksum(reply, 0) != 0xffff {
		t.Fatalf("incorrect ICMPv4 echo response: %x", reply)
	}
	if link.NumQueued() != 0 {
		t.Fatal("extra echo response")
	}
}

func TestUDPGuestAssociationOnWire(t *testing.T) {
	link := channel.New(8, 1500, "")
	flows := make(ipv4Flows, 4)
	engine, err := core.Open(&core.Config{LinkEndpoint: link, DeferredTCP: &core.DeferredTCPConfig{Disabled: true}, TransportHandler: flows})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { link.Close(); engine.Close(); engine.Wait() })

	send := func(payload string) {
		udp := []byte{0x80, 0x30, 0x00, 0x35, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
		injectIPv4(link, 17, append(udp, payload...))
	}
	send("first")
	var flow adapter.UDPConn
	select {
	case flow = <-flows:
	case <-time.After(time.Second):
		t.Fatal("no UDP association")
	}
	defer flow.Close()
	id := flow.ID()
	if id.RemoteAddress.String() != "192.0.2.9" || id.RemotePort != 0x8030 ||
		id.LocalAddress.String() != "198.51.100.23" || id.LocalPort != 53 {
		t.Fatalf("unexpected ID: %+v", id)
	}
	send("second")
	if err := flow.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"first", "second"} {
		var b [64]byte
		n, err := flow.Read(b[:])
		if err != nil || string(b[:n]) != want {
			t.Fatalf("read %q, %v; want %q", b[:n], err, want)
		}
	}
	select {
	case extra := <-flows:
		extra.Close()
		t.Fatal("a second association was opened")
	default:
	}
	if _, err := flow.Write([]byte("answer")); err != nil {
		t.Fatal(err)
	}
	reply := ipv4Reply(t, link, 17)
	if len(reply) != 14 || !bytes.Equal(reply[:4], []byte{0, 53, 0x80, 0x30}) ||
		binary.BigEndian.Uint16(reply[4:6]) != 14 || string(reply[8:]) != "answer" {
		t.Fatalf("incorrect UDP reply: %x", reply)
	}
}
