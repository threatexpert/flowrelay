//go:build linux

package device

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Linux TUN frames are whole IP datagrams. An os.File integrates the
// nonblocking descriptor with Go's poller and guards syscalls against Close.
type fdDevice struct {
	*channel.Endpoint
	linkStatus
	file    *os.File
	raw     syscall.RawConn
	mu      sync.Mutex
	closed  bool
	reading bool
	worker  sync.WaitGroup
}

func open(kind, name string, mtu uint32) (Device, error) {
	switch kind {
	case "fd":
		n, err := strconv.ParseUint(name, 10, 31)
		if err != nil {
			return nil, fmt.Errorf("device: invalid descriptor %q", name)
		}
		return takeFD(int(n), name, mtu)
	case "tun":
		return openNamed(name, mtu)
	}
	return nil, fmt.Errorf("device: unrecognized link type %q", kind)
}

func openNamed(name string, mtu uint32) (Device, error) {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var dev Device
	defer func() {
		if dev == nil {
			_ = unix.Close(fd)
		}
	}()
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, fmt.Errorf("attach TUN %q: %w", name, err)
	}
	control, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(control)
	if mtu > 0 {
		req.SetUint32(mtu)
		if err = unix.IoctlIfreq(control, unix.SIOCSIFMTU, req); err != nil {
			return nil, err
		}
	}
	if err = unix.IoctlIfreq(control, unix.SIOCGIFMTU, req); err != nil {
		return nil, err
	}
	dev, err = takeFD(fd, req.Name(), req.Uint32())
	return dev, err
}

func takeFD(fd int, name string, mtu uint32) (Device, error) {
	if mtu == 0 {
		mtu = 1500
	}
	if mtu > 65535 {
		return nil, fmt.Errorf("device: invalid MTU %d", mtu)
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	if flags&unix.O_PATH != 0 {
		return nil, unix.EBADF
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	// fd is a validated non-negative descriptor. SyscallConn on a non-nil
	// os.File returns a poller handle; it never takes another fd reference.
	raw, _ := f.SyscallConn()
	return &fdDevice{Endpoint: channel.New(0, mtu, ""), linkStatus: newLinkStatus(), file: f, raw: raw}, nil
}

func (d *fdDevice) Name() string { return d.file.Name() }

func (d *fdDevice) Attach(target stack.NetworkDispatcher) {
	if target == nil {
		d.Close()
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.Endpoint.Attach(target)
	if !d.reading {
		d.reading = true
		d.worker.Go(d.receive)
	}
}

func (d *fdDevice) SetMTU(mtu uint32) {
	if mtu > 0 && mtu <= 65535 {
		d.Endpoint.SetMTU(mtu)
	}
}

func (d *fdDevice) receive() {
	for {
		mtu := int(d.MTU())
		v := buffer.NewViewSize(mtu + 1)
		n, err := d.file.Read(v.AsSlice())
		if err != nil || n == 0 || n > mtu {
			v.Release()
			if err != nil {
				if transientIO(err) {
					waitForReadRetry(err)
					continue
				}
				d.finish(fmt.Errorf("read TUN %q: %w", d.Name(), err))
				return
			}
			continue
		}
		v.CapLength(n)
		var protocol tcpip.NetworkProtocolNumber
		switch v.AsSlice()[0] >> 4 {
		case 4:
			protocol = header.IPv4ProtocolNumber
		case 6:
			protocol = header.IPv6ProtocolNumber
		default:
			v.Release()
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
		d.InjectInbound(protocol, p)
		p.DecRef()
	}
}

func (d *fdDevice) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for i, p := range list.AsSlice() {
		if p.Size() > int(d.MTU()) {
			return i, &tcpip.ErrMessageTooLong{}
		}
		parts := p.AsSlices()
		var writeErr error
		controlErr := d.raw.Control(func(fd uintptr) {
			for {
				var n int
				n, writeErr = unix.Writev(int(fd), parts)
				if writeErr == unix.EINTR {
					continue
				}
				if writeErr == nil && n != p.Size() {
					writeErr = io.ErrShortWrite
				}
				return
			}
		})
		switch {
		case controlErr != nil:
			d.finish(fmt.Errorf("write TUN %q: %w", d.Name(), controlErr))
			return i, &tcpip.ErrClosedForSend{}
		case errors.Is(writeErr, unix.EBADF), errors.Is(writeErr, unix.EBADFD),
			errors.Is(writeErr, unix.ENODEV), errors.Is(writeErr, unix.ENXIO),
			errors.Is(writeErr, unix.EIO), errors.Is(writeErr, unix.EPIPE):
			d.finish(fmt.Errorf("write TUN %q: %w", d.Name(), writeErr))
			return i, &tcpip.ErrClosedForSend{}
		case errors.Is(writeErr, unix.EAGAIN), errors.Is(writeErr, unix.ENOBUFS):
			return i, &tcpip.ErrNoBufferSpace{}
		case writeErr != nil:
			return i, &tcpip.ErrAborted{}
		}
	}
	return list.Len(), nil
}

func (d *fdDevice) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	d.finish(nil)
	d.Endpoint.Attach(nil)
	_ = d.file.Close()
	d.Endpoint.Close()
}

func (d *fdDevice) Wait() { d.worker.Wait() }
