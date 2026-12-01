package socks5

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"
)

// A synchronous writer with the same input lifetime as UDPConn.Write.
type frameWriter struct {
	net.Conn
	write func([]byte) (int, error)
}

func (w frameWriter) Write(b []byte) (int, error) { return w.write(b) }

func TestConcurrentWriteDatagrams(t *testing.T) {
	dst := netip.MustParseAddrPort("[2001:db8::5]:53")
	peer := net.UDPAddrFromAddrPort(dst)
	writer := frameWriter{write: func(b []byte) (int, error) {
		addr, data, err := DecodeUDPPacket(b)
		if err != nil || addr.ipPort() != dst || len(data) == 0 {
			return 0, errors.New("invalid frame")
		}
		id := data[0]
		// Give competing writers time to overwrite the frame before the
		// data is consumed. Each worker uses a distinct length and pattern.
		runtime.Gosched()
		if len(data) != int(id)*53 || !bytes.Equal(data, bytes.Repeat([]byte{id}, len(data))) {
			return 0, errors.New("concurrent write changed the UDP payload")
		}
		return len(b), nil
	}}
	p := newPacketConn(writer, nil, dst)
	var wg sync.WaitGroup
	for id := byte(1); id <= 32; id++ {
		wg.Go(func() {
			data := bytes.Repeat([]byte{id}, int(id)*53)
			for range 20 {
				if n, err := p.WriteTo(data, peer); err != nil || n != len(data) {
					t.Errorf("write: %d, %v", n, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// A blocked send must leave another association free to send. This also checks
// that independent clients cannot modify storage borrowed by an active write.
func TestWritersAcrossAssociations(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.10:1001")
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	first := newPacketConn(frameWriter{write: func(b []byte) (int, error) {
		close(started)
		<-release
		_, data, err := DecodeUDPPacket(b)
		if err != nil || string(data) != "first" {
			return 0, errors.New("concurrent association changed the UDP payload")
		}
		return len(b), nil
	}}, nil, dst)
	second := newPacketConn(frameWriter{write: func(b []byte) (int, error) { return len(b), nil }}, nil, dst)
	done := make(chan error, 1)
	go func() { _, err := first.WriteTo([]byte("first"), nil); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first write did not start")
	}
	otherDone := make(chan error, 1)
	go func() { _, err := second.WriteTo([]byte("other"), nil); otherDone <- err }()
	select {
	case err := <-otherDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("second association blocked")
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWriteReusesHeaderAcrossPayloadSizes(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.10:1001")
	peer := net.UDPAddrFromAddrPort(dst)
	var want []byte
	writes := 0
	short := false
	p := newPacketConn(frameWriter{write: func(b []byte) (int, error) {
		writes++
		a, data, err := DecodeUDPPacket(b)
		if err != nil || a.ipPort() != dst || !bytes.Equal(data, want) {
			t.Errorf("unexpected datagram %v %d %v", a, len(data), err)
		}
		if short {
			return len(b) - 1, nil
		}
		return len(b), nil
	}}, nil, dst)
	for _, n := range []int{0, 1400, 12, 65000, 1, 0} {
		want = bytes.Repeat([]byte{byte(n)}, n)
		if got, err := p.WriteTo(want, peer); got != n || err != nil {
			t.Fatalf("size %d: %d, %v", n, got, err)
		}
	}
	short = true
	if _, err := p.WriteTo(nil, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	before := writes
	if _, err := p.WriteTo(make([]byte, 65535), peer); err == nil {
		t.Fatal("accepted oversized frame")
	}
	if _, err := p.WriteTo(nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.11:1001"))); err == nil {
		t.Fatal("accepted wrong destination")
	}
	if writes != before {
		t.Fatal("invalid datagram was sent")
	}
}

// BenchmarkUDPWriteTo measures synchronous userspace framing only. Both paths
// validate the same target, encode the same bytes, and call the same sink.
// EncodePerWrite represents the previous per-datagram allocating implementation.
func BenchmarkUDPWriteTo(b *testing.B) {
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	peer := net.UDPAddrFromAddrPort(dst)
	wireAddr := SerializeAddr("", dst.Addr(), dst.Port())
	for _, size := range []int{64, 1400, 1500} {
		payload := make([]byte, size)
		for _, variant := range []string{"EncodePerWrite", "WriteTo"} {
			b.Run(fmt.Sprintf("%dB/%s", size, variant), func(b *testing.B) {
				sink := frameWriter{write: func(b []byte) (int, error) { return len(b), nil }}
				p := newPacketConn(sink, nil, dst)
				write := p.WriteTo
				if variant == "EncodePerWrite" {
					write = func(payload []byte, addr net.Addr) (int, error) {
						if !p.matchesDestination(addr) {
							return 0, errAddress
						}
						frame, err := EncodeUDPPacket(wireAddr, payload)
						if err != nil {
							return 0, err
						}
						if _, err = p.socket.Write(frame); err != nil {
							return 0, err
						}
						return len(payload), nil
					}
				}
				if _, err := write(payload, peer); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := write(payload, peer); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
