//go:build linux

package device

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const fdTestTimeout = 3 * time.Second

func socketPair(t *testing.T) [2]int {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	})
	return fds
}

func sendDatagram(t *testing.T, fd int, p []byte) {
	t.Helper()
	if err := unix.Send(fd, p, unix.MSG_DONTWAIT); err != nil {
		t.Fatal(err)
	}
}

func readDatagram(t *testing.T, fd int) []byte {
	t.Helper()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	deadline := time.Now().Add(fdTestTimeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("timed out waiting for datagram on fd %d", fd)
		}
		ready, err := unix.Poll(poll, int(remaining.Milliseconds()+1))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || ready != 1 {
			t.Fatalf("waiting for datagram on fd %d: ready=%d err=%v", fd, ready, err)
		}
		break
	}
	b := make([]byte, 65536)
	n, _, err := unix.Recvfrom(fd, b, unix.MSG_DONTWAIT)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

func until[T any](t *testing.T, ch <-chan T, operation string) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(fdTestTimeout):
		t.Fatalf("timed out waiting for %s", operation)
	}
	panic("unreachable")
}

func closeDevice(t *testing.T, dev Device) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		dev.Close()
		dev.Wait()
		close(done)
	}()
	until(t, done, "device close and reader exit")
}

func borrowSocket(t *testing.T, fd int, mtu uint32) Device {
	t.Helper()
	dev, err := OpenBorrowedFD(fd, mtu)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeDevice(t, dev) })
	return dev
}

type observedFrame struct {
	protocol tcpip.NetworkProtocolNumber
	data     []byte
}
type frameSink chan observedFrame

func (s frameSink) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	s <- observedFrame{proto, bytes.Join(p.AsSlices(), nil)}
}
func (s frameSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// Use the experimental IP protocol number 253 so neither family needs a transport header.
func ipFrame(v6 bool, payload []byte) []byte {
	if v6 {
		p := make([]byte, 40)
		p[0], p[6], p[7] = 0x60, 253, 64
		binary.BigEndian.PutUint16(p[4:6], uint16(len(payload)))
		copy(p[8:12], []byte{0x20, 1, 0x0d, 0xb8})
		copy(p[24:28], p[8:12])
		p[23], p[39] = 1, 2
		return append(p, payload...)
	}
	p := make([]byte, 20)
	p[0], p[8], p[9] = 0x45, 64, 253
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)+len(payload)))
	copy(p[12:16], []byte{192, 0, 2, 1})
	copy(p[16:20], []byte{192, 0, 2, 2})
	var sum uint32
	for i := 0; i < len(p); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return append(p, payload...)
}

func packetBatch(frames ...[]byte) stack.PacketBufferList {
	var list stack.PacketBufferList
	for _, frame := range frames {
		// Keep the IP header and its payload in distinct buffers to exercise vectored writes.
		hlen := 20
		if frame[0]>>4 == 6 {
			hlen = 40
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{
			ReserveHeaderBytes: hlen, Payload: buffer.MakeWithData(frame[hlen:]),
		})
		copy(p.NetworkHeader().Push(hlen), frame[:hlen])
		list.PushBack(p)
	}
	return list
}

func TestBorrowedDescriptorDatagrams(t *testing.T) {
	fds := socketPair(t)
	dev := borrowSocket(t, fds[0], 0)
	got := make(frameSink, 2)
	dev.Attach(got)
	ip4 := ipFrame(false, []byte("IPv4 message"))
	ip6 := ipFrame(true, []byte("IPv6 message"))
	for _, want := range []observedFrame{{header.IPv4ProtocolNumber, ip4}, {header.IPv6ProtocolNumber, ip6}} {
		sendDatagram(t, fds[1], want.data)
		frame := until(t, got, "inbound IP packet")
		if frame.protocol != want.protocol || !bytes.Equal(frame.data, want.data) {
			t.Fatalf("inbound got protocol %x bytes %x, want %x %x", frame.protocol, frame.data, want.protocol, want.data)
		}
	}
	batch := packetBatch(ip6, ip4)
	defer batch.DecRef()
	if n, err := dev.WritePackets(batch); n != 2 || err != nil {
		t.Fatalf("write batch: n=%d err=%v", n, err)
	}
	for _, want := range [][]byte{ip6, ip4} {
		if got := readDatagram(t, fds[1]); !bytes.Equal(got, want) {
			t.Fatalf("outbound got %x, want %x", got, want)
		}
	}
	closeDevice(t, dev)
	sendDatagram(t, fds[1], ip6)
	if got := readDatagram(t, fds[0]); !bytes.Equal(got, ip6) {
		t.Fatalf("after close caller read %x", got)
	}
	sendDatagram(t, fds[0], ip4)
	if got := readDatagram(t, fds[1]); !bytes.Equal(got, ip4) {
		t.Fatalf("after close peer read %x", got)
	}
}

func TestDescriptorFrameMTU(t *testing.T) {
	const mtu = 1280
	fds := socketPair(t)
	dev := borrowSocket(t, fds[0], mtu)
	got := make(frameSink, 3)
	dev.Attach(got)
	boundary := ipFrame(true, bytes.Repeat([]byte{'a'}, mtu-40))
	oversize := ipFrame(true, bytes.Repeat([]byte{'b'}, mtu-39))
	sendDatagram(t, fds[1], oversize)
	sendDatagram(t, fds[1], boundary)
	if packet := until(t, got, "first accepted inbound frame"); !bytes.Equal(packet.data, boundary) {
		t.Fatalf("first received IPv6 payload after oversized datagram: length=%d", len(packet.data))
	}
	batch := packetBatch(boundary, oversize, boundary)
	defer batch.DecRef()
	n, err := dev.WritePackets(batch)
	if _, ok := err.(*tcpip.ErrMessageTooLong); n != 1 || !ok {
		t.Fatalf("oversize batch: n=%d err=%v", n, err)
	}
	if got := readDatagram(t, fds[1]); !bytes.Equal(got, boundary) {
		t.Fatalf("outbound MTU boundary frame differs")
	}
	var probe [1]byte
	if _, _, err := unix.Recvfrom(fds[1], probe[:], unix.MSG_DONTWAIT); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unexpected extra datagram or receive error: %v", err)
	}
}

func TestDescriptorCloseWhileOutputFull(t *testing.T) {
	fds := socketPair(t)
	if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
		t.Fatal(err)
	}
	dev := borrowSocket(t, fds[0], 1500)
	sink := make(frameSink, 1)
	dev.Attach(sink)
	frame := ipFrame(false, bytes.Repeat([]byte{7}, 1000))
	sendDatagram(t, fds[1], frame)
	until(t, sink, "attached receive worker")
	for {
		err := unix.Send(fds[0], frame, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	backpressure := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		batch := packetBatch(frame)
		defer batch.DecRef()
		for {
			n, err := dev.WritePackets(batch)
			if n != 0 {
				done <- fmt.Errorf("full socket accepted %d packets", n)
				return
			}
			switch err.(type) {
			case *tcpip.ErrNoBufferSpace:
				select {
				case backpressure <- struct{}{}:
				default:
				}
				runtime.Gosched()
			case *tcpip.ErrClosedForSend:
				done <- nil
				return
			default:
				done <- fmt.Errorf("unexpected write result %v", err)
				return
			}
		}
	}()
	select {
	case <-backpressure:
	case err := <-done:
		t.Fatalf("writer stopped before close: %v", err)
	case <-time.After(fdTestTimeout):
		t.Fatal("write blocked on full output queue")
	}
	select {
	case err := <-dev.(*fdDevice).LinkFailure():
		t.Fatalf("output congestion signaled link failure: %v", err)
	default:
	}
	closeDevice(t, dev)
	if err := until(t, done, "writer to observe close"); err != nil {
		t.Fatal(err)
	}
}

// Count live duplicates of the same open socket or file by its /proc target.
func matchingDescriptors(t *testing.T, fd int) []int {
	t.Helper()
	dir := "/proc/self/fd/"
	target, err := os.Readlink(dir + strconv.Itoa(fd))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var matches []int
	for _, e := range entries {
		link, err := os.Readlink(dir + e.Name())
		if os.IsNotExist(err) {
			continue
		} // ReadDir has closed its own descriptor.
		if err != nil {
			t.Fatal(err)
		}
		if link == target {
			n, err := strconv.Atoi(e.Name())
			if err != nil {
				t.Fatal(err)
			}
			matches = append(matches, n)
		}
	}
	return matches
}

func requireClosed(t *testing.T, fd int) {
	t.Helper()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("fd %d after close: %v", fd, err)
	}
}

func TestBorrowedDescriptorReuseAndCloseOnExec(t *testing.T) {
	fds := socketPair(t)
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 32; attempt++ {
		dev, err := OpenBorrowedFD(fds[0], 0)
		if err != nil {
			t.Fatal(err)
		}
		matches := matchingDescriptors(t, fds[0])
		if len(matches) != 2 {
			dev.Close()
			t.Fatalf("socket descriptors %v", matches)
		}
		owned := matches[0]
		if owned == fds[0] {
			owned = matches[1]
		}
		flags, err := unix.FcntlInt(uintptr(owned), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			dev.Close()
			t.Fatalf("duplicate fd %d flags=%x error=%v", owned, flags, err)
		}
		sourceFlags, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0)
		if err != nil || sourceFlags&unix.FD_CLOEXEC != 0 {
			dev.Close()
			t.Fatalf("caller fd flags changed: flags=%x error=%v", sourceFlags, err)
		}
		dev.Attach(make(frameSink, 1))
		closeDevice(t, dev)
		requireClosed(t, owned)
		// A different socket immediately reclaims the released number. A stale
		// close from the previous device would now invalidate the peer.
		replacement, err := unix.FcntlInt(uintptr(fds[1]), unix.F_DUPFD_CLOEXEC, owned)
		if err != nil {
			t.Fatal(err)
		}
		if replacement != owned {
			_ = unix.Close(replacement)
			t.Fatalf("requested fd %d, reused %d", owned, replacement)
		}
		dev.Close()
		payload := []byte{byte(attempt)}
		sendDatagram(t, replacement, payload)
		if got := readDatagram(t, fds[0]); !bytes.Equal(got, payload) {
			t.Fatalf("read %x, want %x", got, payload)
		}
		if err := unix.Close(replacement); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDescriptorOpenFailures(t *testing.T) {
	fds := socketPair(t)
	// O_PATH is a valid descriptor without I/O capabilities.
	dir := t.TempDir()
	pathFD, err := unix.Open(dir, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pathFD)
	for _, tc := range []struct {
		name  string
		fd    int
		mtu   uint32
		cause error
	}{
		{"bad descriptor", 2147483647, 1500, unix.EBADF},
		{"path only", pathFD, 1500, unix.EBADF},
		{"out-of-range MTU", fds[0], 65536, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, open := range []func() (Device, error){
				func() (Device, error) { return OpenBorrowedFD(tc.fd, tc.mtu) },
				func() (Device, error) { return Open("fd://"+strconv.Itoa(tc.fd), tc.mtu) },
			} {
				dev, err := open()
				if dev != nil || err == nil || tc.cause != nil && !errors.Is(err, tc.cause) {
					t.Fatalf("failed open: device=%T err=%v, want nil device and cause %v", dev, err, tc.cause)
				}
				if tc.fd != 2147483647 {
					if matches := matchingDescriptors(t, tc.fd); len(matches) != 1 {
						t.Fatalf("failed open left descriptors %v", matches)
					}
				}
			}
		})
	}
	sendDatagram(t, fds[0], []byte{42})
	if got := readDatagram(t, fds[1]); !bytes.Equal(got, []byte{42}) {
		t.Fatalf("caller-owned descriptor sent %x", got)
	}
}

func TestOwnedDescriptorTransfer(t *testing.T) {
	fds := socketPair(t)
	owned, err := unix.FcntlInt(uintptr(fds[0]), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := Open("fd://"+strconv.Itoa(owned), 0)
	if err != nil {
		_ = unix.Close(owned)
		t.Fatal(err)
	}
	if got := matchingDescriptors(t, fds[0]); len(got) != 2 {
		dev.Close()
		t.Fatalf("fd:// open left socket descriptors %v", got)
	}
	closeDevice(t, dev)
	requireClosed(t, owned)
	if got := matchingDescriptors(t, fds[0]); len(got) != 1 {
		t.Fatalf("fd:// close left socket descriptors %v", got)
	}
}

func TestUnattachedDescriptorsRemainIdle(t *testing.T) {
	fds := socketPair(t)
	before := runtime.NumGoroutine()
	const count = 48
	var devices []Device
	defer func() {
		for _, d := range devices {
			d.Close()
			d.Wait()
		}
	}()
	for i := 0; i < count; i++ {
		dev, err := OpenBorrowedFD(fds[0], 1500)
		if err != nil {
			t.Fatal(err)
		}
		devices = append(devices, dev)
	}
	// Many simultaneously open devices distinguish a per-device worker from
	// unrelated goroutines that the runtime or other package users may start.
	if now := runtime.NumGoroutine(); now > before+2 {
		t.Fatalf("%d idle devices increased goroutines from %d to %d", count, before, now)
	}
	marker := ipFrame(false, []byte("still queued"))
	sendDatagram(t, fds[1], marker)
	for _, d := range devices {
		d.Close()
		d.Wait()
	}
	if got := readDatagram(t, fds[0]); !bytes.Equal(got, marker) {
		t.Fatalf("unattached devices changed or consumed pending datagram")
	}
	if got := matchingDescriptors(t, fds[0]); len(got) != 1 {
		t.Fatalf("unattached devices left descriptors %v", got)
	}
}
