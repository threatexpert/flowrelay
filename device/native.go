//go:build windows || darwin

package device

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type nativeDevice struct {
	*channel.Endpoint
	linkStatus
	tun    tun.Device
	name   string
	mtu    int
	mu     sync.Mutex
	closed bool
	cancel context.CancelFunc
	work   sync.WaitGroup
}

func open(kind, name string, mtu uint32) (Device, error) {
	if kind != "tun" {
		return nil, fmt.Errorf("device: unsupported link scheme %q", kind)
	}
	if mtu == 0 {
		mtu = defaultNativeMTU
	}
	t, err := tun.CreateTUN(name, int(mtu))
	if err != nil {
		return nil, fmt.Errorf("open TUN %q: %w", name, err)
	}
	dev, err := newNativeDevice(t)
	if err != nil {
		return nil, err
	}
	return dev, nil
}

func newNativeDevice(t tun.Device) (*nativeDevice, error) {
	mtu, err := t.MTU()
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("read TUN MTU: %w", err)
	}
	if mtu < 1 || mtu > 65535 {
		t.Close()
		return nil, fmt.Errorf("device: invalid TUN MTU %d", mtu)
	}
	name, err := t.Name()
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("read TUN name: %w", err)
	}
	return &nativeDevice{
		Endpoint: channel.New(1024, uint32(mtu), ""), linkStatus: newLinkStatus(),
		tun: t, name: name, mtu: mtu,
	}, nil
}

func (d *nativeDevice) Name() string { return d.name }

func (d *nativeDevice) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		// gVisor detaches its NIC before waiting for link workers. Release the
		// native read here so teardown also works if initiated by the stack.
		d.Close()
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.Endpoint.Attach(dispatcher)
	if d.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.work.Go(func() {
		defer cancel()
		d.readLoop()
	})
	d.work.Go(func() { d.writeLoop(ctx) })
	d.work.Go(func() {
		// WireGuard's utun route listener publishes interface events and can
		// stall shutdown if its event buffer fills.
		for range d.tun.Events() {
		}
	})
}

func (d *nativeDevice) readLoop() {
	packets := make([][]byte, 1)
	sizes := make([]int, 1)
	for {
		// Give each packet its own reference-counted backing store. A
		// dispatcher may retain it after InjectInbound returns.
		v := buffer.NewViewSize(nativeOffset + d.mtu)
		packets[0] = v.AsSlice()
		n, err := d.tun.Read(packets, sizes, nativeOffset)
		packets[0] = nil
		if err != nil {
			v.Release()
			if transientNativeIO(err) {
				waitForReadRetry(err)
				continue
			}
			d.finish(fmt.Errorf("read TUN %q: %w", d.name, err))
			return
		}
		if n == 0 || sizes[0] < 1 || sizes[0] > d.mtu {
			v.Release()
			continue
		}
		v.TrimFront(nativeOffset)
		v.CapLength(sizes[0])
		proto := header.IPv4ProtocolNumber
		switch header.IPVersion(v.AsSlice()) {
		case header.IPv4Version:
		case header.IPv6Version:
			proto = header.IPv6ProtocolNumber
		default:
			v.Release()
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithView(v)})
		d.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func (d *nativeDevice) writeLoop(ctx context.Context) {
	packets := make([][]byte, 1)
	for {
		pkt := d.ReadContext(ctx)
		if pkt == nil {
			return
		}
		// NativeTun fills the utun address-family header inside the reserved
		// prefix on macOS. Wintun consumes the IP packet directly.
		data := make([]byte, nativeOffset, nativeOffset+pkt.Size())
		for _, part := range pkt.AsSlices() {
			data = append(data, part...)
		}
		pkt.DecRef()
		if len(data) > nativeOffset {
			packets[0] = data
			n, err := d.tun.Write(packets, nativeOffset)
			if err == nil && n != 1 {
				err = io.ErrShortWrite
			}
			if err != nil {
				// Congestion and an unsupported individual datagram do not
				// make subsequent packets unusable.
				if transientNativeIO(err) || errors.Is(err, syscall.EMSGSIZE) ||
					errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EINVAL) {
					continue
				}
				d.finish(fmt.Errorf("write TUN %q: %w", d.name, err))
				return
			}
		}
	}
}

func (d *nativeDevice) Wait() { d.work.Wait() }

func (d *nativeDevice) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	d.finish(nil)
	d.Endpoint.Attach(nil)
	if d.cancel != nil {
		d.cancel()
	}
	_ = d.tun.Close()
	d.Endpoint.Close()
}
