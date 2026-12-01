package core_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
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

// Addresses and transport fields below are wire-oriented: the guest sends from
// port 41000 to port 443. The return packet must have the reverse tuple.
var (
	v6Guest  = netip.MustParseAddr("2001:db8:1::17").As16()
	v6Target = netip.MustParseAddr("2001:db8:2::35").As16()
)

type v6Handler struct{ opened atomic.Int32 }

func (h *v6Handler) HandleTCP(c adapter.TCPConn) { h.opened.Add(1); c.Close() }
func (h *v6Handler) HandleUDP(c adapter.UDPConn) { h.opened.Add(1); c.Close() }

func v6Packet(next byte, payload []byte) []byte {
	ip := make([]byte, 40, 40+len(payload))
	ip[0], ip[6], ip[7] = 0x60, next, 48
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(payload)))
	copy(ip[8:24], v6Guest[:])
	copy(ip[24:40], v6Target[:])
	return append(ip, payload...)
}

func v6Sum(src, dst []byte, next byte, payload []byte) uint16 {
	var pseudo [40]byte
	copy(pseudo[:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload)))
	pseudo[39] = next
	return checksum.Checksum(payload, checksum.Checksum(pseudo[:], 0))
}

func v6Transport(tcp bool, flags byte) []byte {
	payload := []byte("fragmented datagram")
	next, sumAt := byte(17), 6
	transport := make([]byte, 8)
	if tcp {
		next, sumAt = 6, 16
		transport = make([]byte, 20)
		transport[12], transport[13] = 5<<4, flags
		binary.BigEndian.PutUint32(transport[4:8], 123)
		binary.BigEndian.PutUint32(transport[8:12], 321)
		payload = nil
	} else {
		binary.BigEndian.PutUint16(transport[4:6], uint16(len(transport)+len(payload)))
	}
	binary.BigEndian.PutUint16(transport[0:2], 41000)
	binary.BigEndian.PutUint16(transport[2:4], 443)
	transport = append(transport, payload...)
	binary.BigEndian.PutUint16(transport[sumAt:], ^v6Sum(v6Guest[:], v6Target[:], next, transport))
	return transport
}

func v6Fragment(field uint16, data []byte) []byte {
	f := []byte{17, 0, 0, 0, 0xba, 0xdc, 0xaf, 0xe}
	binary.BigEndian.PutUint16(f[2:4], field)
	return v6Packet(44, append(f, data...))
}

func v6Inject(link *channel.Endpoint, wire []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(wire)})
	defer pkt.DecRef()
	link.InjectInbound(header.IPv6ProtocolNumber, pkt)
}

func TestIPv6TransportRejectionOnWire(t *testing.T) {
	udp := v6Transport(false, 0)
	badUDP := bytes.Clone(udp)
	badUDP[len(badUDP)-1] ^= 1
	shortUDP := bytes.Clone(udp)
	binary.BigEndian.PutUint16(shortUDP[4:6], 7)
	tcp := v6Transport(true, 2)
	badTCP := bytes.Clone(tcp)
	badTCP[16] ^= 1
	extension := func(next byte, payload []byte) []byte {
		return v6Packet(60, append([]byte{next, 0, 0, 0, 0, 0, 0, 0}, payload...))
	}
	tests := []struct {
		name   string
		inputs [][]byte
		reply  byte
	}{
		{"UDP destination options", [][]byte{extension(17, udp)}, 58},
		{"TCP destination options", [][]byte{extension(6, tcp)}, 6},
		{"out-of-order UDP fragments", [][]byte{v6Fragment(16, udp[16:]), v6Fragment(1, udp[:16])}, 58},
		{"UDP checksum after reassembly", [][]byte{v6Fragment(1, badUDP[:16]), v6Fragment(16, badUDP[16:])}, 0},
		{"UDP bad length", [][]byte{v6Packet(17, shortUDP)}, 0},
		{"TCP bad checksum", [][]byte{extension(6, badTCP)}, 0},
		{"TCP reset", [][]byte{v6Packet(6, v6Transport(true, 4))}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			link := channel.New(8, 1500, "")
			handler := new(v6Handler)
			engine, err := core.Open(&core.Config{LinkEndpoint: link, DeferredTCP: &core.DeferredTCPConfig{Disabled: true}, TransportHandler: handler, RejectIPv6: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { link.Close(); engine.Close(); engine.Wait() })

			for i, wire := range tc.inputs {
				v6Inject(link, wire)
				if i+1 < len(tc.inputs) && link.NumQueued() != 0 {
					t.Fatal("reply sent before reassembly finished")
				}
			}
			limit := time.Second
			if tc.reply == 0 {
				limit = 25 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			reply := link.ReadContext(ctx)
			if reply != nil {
				defer reply.DecRef()
			}
			if n := handler.opened.Load(); n != 0 {
				t.Fatalf("opened %d rejected flows", n)
			}
			if tc.reply == 0 {
				if reply != nil {
					t.Fatal("unexpected response")
				}
				return
			}
			if reply == nil {
				t.Fatal("missing rejection")
			}
			view := reply.ToView()
			defer view.Release()
			wire := view.AsSlice()
			if len(wire) < 48 || wire[6] != tc.reply || !bytes.Equal(wire[8:24], v6Target[:]) || !bytes.Equal(wire[24:40], v6Guest[:]) {
				t.Fatalf("unexpected IPv6 reply: %x", wire)
			}
			body := wire[40:]
			if sum := v6Sum(wire[8:24], wire[24:40], tc.reply, body); sum != 0xffff {
				t.Fatalf("bad reply checksum: %04x", sum)
			}
			switch tc.reply {
			case 58:
				if body[0] != 1 || body[1] != 1 {
					t.Fatalf("ICMP type/code = %v", body[:2])
				}
				if len(tc.inputs) == 1 && !bytes.Equal(body[8:], tc.inputs[0]) {
					t.Fatalf("unexpected quoted packet: %x", body[8:])
				}
			case 6:
				if len(body) < 20 || binary.BigEndian.Uint16(body) != 443 || binary.BigEndian.Uint16(body[2:]) != 41000 ||
					body[13] != 0x14 || binary.BigEndian.Uint32(body[8:]) != 124 {
					t.Fatalf("incorrect SYN rejection: %x", body)
				}
			}
		})
	}
}
