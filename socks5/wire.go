// Package socks5 provides an optional RFC 1928 outbound and wire codec.
package socks5

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	AtypIPv4        = 1
	AtypDomainName  = 3
	AtypIPv6        = 4
	CmdConnect      = 1
	CmdUDPAssociate = 3
	MaxAddrLen      = 259 // type, length, 255 host bytes, port
)

var errAddress = errors.New("socks5: invalid destination")

// Addr is the wire representation of a SOCKS destination.
type Addr []byte

// endOfHost locates the first port byte from a complete address prefix.
func endOfHost(a []byte) int {
	if len(a) > 0 {
		switch a[0] {
		case AtypIPv4:
			return 1 + net.IPv4len
		case AtypIPv6:
			return 1 + net.IPv6len
		case AtypDomainName:
			if len(a) > 1 && a[1] > 0 {
				return 2 + int(a[1])
			}
		}
	}
	return -1
}

func (a Addr) Valid() bool {
	end := endOfHost(a)
	return end > 0 && len(a) == end+2
}

func (a Addr) ipPort() netip.AddrPort {
	if a.Valid() && a[0] != AtypDomainName {
		end := len(a) - 2
		ip, _ := netip.AddrFromSlice(a[1:end])
		return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(a[end:]))
	}
	return netip.AddrPort{}
}

func (a Addr) UDPAddr() *net.UDPAddr {
	if ip := a.ipPort(); ip.IsValid() {
		return net.UDPAddrFromAddrPort(ip)
	}
	return nil
}

func (a Addr) String() string {
	if ip := a.ipPort(); ip.IsValid() {
		return ip.String()
	}
	if !a.Valid() {
		return ""
	}
	end := len(a) - 2
	return net.JoinHostPort(string(a[2:end]), strconv.FormatUint(uint64(binary.BigEndian.Uint16(a[end:])), 10))
}

func encodeIP(ip netip.Addr, port uint16) Addr {
	if !ip.IsValid() || ip.Zone() != "" {
		return nil
	}
	ip = ip.Unmap()
	family := byte(AtypIPv6)
	if ip.Is4() {
		family = AtypIPv4
	}
	wire := make([]byte, 1, 1+ip.BitLen()/8+2)
	wire[0] = family
	return binary.BigEndian.AppendUint16(append(wire, ip.AsSlice()...), port)
}

func SerializeAddr(domain string, ip netip.Addr, port uint16) Addr {
	if domain == "" {
		return encodeIP(ip, port)
	}
	if len(domain) > 255 {
		return nil
	}
	end := 2 + len(domain)
	wire := make(Addr, end+2)
	wire[0], wire[1] = AtypDomainName, byte(len(domain))
	copy(wire[2:], domain)
	binary.BigEndian.PutUint16(wire[end:], port)
	return wire
}

func ParseAddrString(text string) Addr {
	if endpoint, err := netip.ParseAddrPort(text); err == nil {
		return encodeIP(endpoint.Addr(), endpoint.Port())
	}
	name, service, err := net.SplitHostPort(text)
	if err != nil || name == "" {
		return nil
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return nil
	}
	// SplitHostPort also accepts bracketed IPv4 literals.
	if ip, err := netip.ParseAddr(name); err == nil {
		return encodeIP(ip, uint16(port))
	}
	return SerializeAddr(name, netip.Addr{}, uint16(port))
}

func ParseAddr(peer net.Addr) Addr {
	if peer == nil {
		return nil
	}
	switch p := peer.(type) {
	case *net.UDPAddr:
		if p == nil {
			return nil
		}
		return encodeIP(p.AddrPort().Addr(), uint16(p.Port))
	case *net.TCPAddr:
		if p == nil {
			return nil
		}
		return encodeIP(p.AddrPort().Addr(), uint16(p.Port))
	case interface{ AddrPort() netip.AddrPort }:
		endpoint := p.AddrPort()
		return encodeIP(endpoint.Addr(), endpoint.Port())
	}
	return ParseAddrString(peer.String())
}

// ReadAddr uses caller-provided storage and leaves the first payload byte unread.
func ReadAddr(r io.Reader, buf []byte) (Addr, error) {
	if len(buf) < MaxAddrLen {
		return nil, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return nil, err
	}
	consumed := 1
	if buf[0] == AtypDomainName {
		if _, err := io.ReadFull(r, buf[1:2]); err != nil {
			return nil, err
		}
		consumed = 2
	}
	end := endOfHost(buf[:consumed])
	if end < 0 {
		return nil, errAddress
	}
	wire := Addr(buf[:end+2])
	_, err := io.ReadFull(r, wire[consumed:])
	if err != nil {
		return nil, err
	}
	return wire, nil
}

func DecodeUDPPacket(frame []byte) (Addr, []byte, error) {
	if len(frame) < 4 || binary.BigEndian.Uint16(frame) != 0 || frame[2] != 0 {
		return nil, nil, errors.New("socks5: invalid UDP header")
	}
	body := frame[3:]
	end := endOfHost(body)
	if end < 0 || end+2 > len(body) {
		return nil, nil, errAddress
	}
	return Addr(body[:end+2]), body[end+2:], nil
}

func EncodeUDPPacket(target Addr, payload []byte) ([]byte, error) {
	if !target.Valid() {
		return nil, errAddress
	}
	start := 3 + len(target)
	frame := make([]byte, start+len(payload))
	copy(frame[3:start], target)
	copy(frame[start:], payload)
	return frame, nil
}
