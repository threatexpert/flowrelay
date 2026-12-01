package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// DialUDP creates one association for dst. The relay socket is connected to the
// address from the proxy's reply and accepts inner datagrams only from dst.
func (c *Client) DialUDP(ctx context.Context, _, dst netip.AddrPort) (net.PacketConn, error) {
	if !dst.IsValid() || dst.Addr().Zone() != "" {
		return nil, errAddress
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	control, bound, err := c.command(ctx, CmdUDPAssociate, SerializeAddr("", netip.IPv4Unspecified(), 0))
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(bound.String())
	if err != nil || port == "0" {
		control.Close()
		return nil, errors.New("socks5: invalid UDP relay address")
	}
	if ip := bound.ipPort(); ip.IsValid() && ip.Addr().IsUnspecified() {
		// Reuse the address of the actual TCP connection; a second lookup of
		// the proxy hostname could select a different host or address family.
		host = control.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String()
	}
	dialer := net.Dialer{Timeout: c.connect}
	socket, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(host, port))
	if err != nil {
		control.Close()
		return nil, err
	}
	pc := newPacketConn(socket, control, dst)
	go func() {
		_, _ = io.Copy(io.Discard, control)
		pc.Close()
	}()
	return pc, nil
}

type packetConn struct {
	socket, control net.Conn
	peer            netip.AddrPort
	writeMu         sync.Mutex
	// sendHeader always spans just the SOCKS5 prefix. The backing array grows
	// to fit datagrams previously sent by this association.
	sendHeader []byte
	closeOnce  sync.Once
	closeErr   error
}

func newPacketConn(socket, control net.Conn, dst netip.AddrPort) *packetConn {
	addr := SerializeAddr("", dst.Addr(), dst.Port())
	header := make([]byte, 3+len(addr))
	copy(header[3:], addr)
	return &packetConn{socket: socket, control: control, peer: dst, sendHeader: header}
}

func (p *packetConn) Close() error {
	p.closeOnce.Do(func() {
		p.closeErr = errors.Join(p.socket.Close(), p.control.Close())
	})
	return p.closeErr
}

func (p *packetConn) LocalAddr() net.Addr                { return p.socket.LocalAddr() }
func (p *packetConn) SetDeadline(t time.Time) error      { return p.socket.SetDeadline(t) }
func (p *packetConn) SetReadDeadline(t time.Time) error  { return p.socket.SetReadDeadline(t) }
func (p *packetConn) SetWriteDeadline(t time.Time) error { return p.socket.SetWriteDeadline(t) }

func (p *packetConn) matchesDestination(addr net.Addr) bool {
	if addr == nil {
		return true
	}
	if a, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		ap := a.AddrPort()
		return ap.Port() == p.peer.Port() && ap.Addr().Unmap() == p.peer.Addr()
	}
	return ParseAddr(addr).ipPort() == p.peer
}

func (p *packetConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	if !p.matchesDestination(addr) {
		return 0, errors.New("socks5: destination differs from UDP flow")
	}
	// A connected UDP socket serializes sends. Hold the per-association
	// lock through Write so another caller cannot overwrite a pending frame.
	// Close and SetWriteDeadline remain independent and can interrupt it.
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	header := p.sendHeader
	if len(payload) > 65535-len(header) {
		return 0, errors.New("socks5: UDP datagram too large")
	}
	frame := append(header, payload...)
	p.sendHeader = frame[:len(header)]
	n, err := p.socket.Write(frame)
	if err != nil {
		return 0, err
	}
	if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(payload), nil
}

// A full-size wire buffer avoids truncating the payload to make room for the
// SOCKS header when the caller supplies an exactly sized payload buffer.
var packetBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

func (p *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	frame := b
	if len(frame) < 65535 {
		buf := packetBuffers.Get().(*[65535]byte)
		defer packetBuffers.Put(buf)
		frame = buf[:]
	}
	for {
		n, err := p.socket.Read(frame)
		if err != nil {
			return 0, nil, err
		}
		addr, data, err := DecodeUDPPacket(frame[:n])
		if err != nil || addr.ipPort() != p.peer {
			continue
		}
		return copy(b, data), net.UDPAddrFromAddrPort(p.peer), nil
	}
}
