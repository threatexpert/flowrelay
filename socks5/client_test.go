package socks5

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func serveOne(t *testing.T, fn func(net.Conn) error) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			err = fn(conn)
		}
		done <- err
	}()
	t.Cleanup(func() {
		l.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy did not finish")
		}
	})
	return l.Addr().String()
}

func readBytes(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("got %x, want %x", got, want)
	}
	return nil
}

func TestTCPAuthenticatedConnect(t *testing.T) {
	dst := netip.MustParseAddrPort("[2001:db8::9]:443")
	addr := SerializeAddr("", dst.Addr(), dst.Port())
	l := serveOne(t, func(c net.Conn) error {
		if err := readBytes(c, []byte{5, 1, 2}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return err
		}
		if err := readBytes(c, []byte{1, 1, 'u', 2, '@', 'p'}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return err
		}
		if err := readBytes(c, append([]byte{5, 1, 0}, addr...)); err != nil {
			return err
		}
		_, err := c.Write(append([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, []byte("response")...))
		return err
	})
	client, err := New("socks5://u:%40p@" + l)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, err := client.DialTCP(ctx, netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	if err := readBytes(c, []byte("response")); err != nil {
		t.Fatal(err)
	}
}

func TestAbandonedSOCKSHandshakeClosesControl(t *testing.T) {
	for _, cancelFromServer := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancel_from_server_%t", cancelFromServer), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			listener := serveOne(t, func(socket net.Conn) error {
				var greeting [3]byte
				if _, err := io.ReadFull(socket, greeting[:]); err != nil {
					return err
				}
				if cancelFromServer {
					cancel()
				}
				if _, err := socket.Read(greeting[:]); err != io.EOF {
					return fmt.Errorf("unfinished SOCKS connection remained open: %v", err)
				}
				return nil
			})
			budget := 150 * time.Millisecond
			if cancelFromServer {
				budget = 3 * time.Second
			}
			client, err := NewWithTimeouts(listener, time.Second, budget)
			if err != nil {
				t.Fatal(err)
			}
			want := context.DeadlineExceeded
			if cancelFromServer {
				want = context.Canceled
			}
			socket, err := client.DialTCP(ctx, netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.10:25"))
			if socket != nil {
				socket.Close()
				t.Fatal("unfinished SOCKS handshake yielded an outbound")
			}
			if !errors.Is(err, want) {
				t.Errorf("DialTCP returned %v, want %v", err, want)
			}
		})
	}
}

func TestUDPFlow(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.SetDeadline(time.Now().Add(4 * time.Second))
	endControl := make(chan struct{})
	defer close(endControl)
	wildcard := SerializeAddr("", netip.IPv4Unspecified(), relay.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	addr := serveOne(t, func(c net.Conn) error {
		if err := readBytes(c, []byte{5, 1, 0}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return err
		}
		if err := readBytes(c, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return err
		}
		if _, err := c.Write(append([]byte{5, 0, 0}, wildcard...)); err != nil {
			return err
		}
		<-endControl
		return nil
	})
	client, err := New(addr)
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("192.0.2.5:443")
	p, err := client.DialUDP(context.Background(), netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.SetDeadline(time.Now().Add(4 * time.Second))
	if n, err := p.WriteTo([]byte("ping"), net.UDPAddrFromAddrPort(dst)); err != nil || n != 4 {
		t.Fatalf("write %d, %v", n, err)
	}
	b := make([]byte, 128)
	n, peer, err := relay.ReadFromUDP(b)
	if err != nil {
		t.Fatal(err)
	}
	wire, payload, err := DecodeUDPPacket(b[:n])
	if err != nil || wire.String() != dst.String() || string(payload) != "ping" {
		t.Fatalf("wrong datagram: %x %v", b[:n], err)
	}
	wrong := ParseAddrString("192.0.2.5:444")
	for _, a := range []Addr{wrong, wire} {
		packet, err := EncodeUDPPacket(a, []byte(a.String()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := relay.WriteToUDP(packet, peer); err != nil {
			t.Fatal(err)
		}
	}
	exact := make([]byte, len(dst.String()))
	n, from, err := p.ReadFrom(exact)
	if err != nil || from.String() != dst.String() || string(exact[:n]) != dst.String() {
		t.Fatalf("read %q %v %v", exact[:n], from, err)
	}
	endControl <- struct{}{}
	// Even an idle data read must immediately wake when control reaches EOF.
	p.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = p.ReadFrom(b)
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("control EOF: %v", err)
	}
}

func TestCredentialErrorsDoNotEchoInput(t *testing.T) {
	for _, input := range []string{"socks5://u:secret@host:invalid", "http://u:secret@host:80", "socks5://u:secret@host:1/path"} {
		_, err := New(input)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("unexpected error %v", err)
		}
	}
}

func TestWireBoundaries(t *testing.T) {
	for _, s := range []string{"127.0.0.1:0", "[2001:db8::8]:443", strings.Repeat("a", 255) + ":65535"} {
		a := ParseAddrString(s)
		if a.String() != s {
			t.Fatalf("address %s = %s", s, a)
		}
		b, err := ReadAddr(bytes.NewReader(a), make([]byte, MaxAddrLen))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("read address: %x, %v", b, err)
		}
		frame, err := EncodeUDPPacket(a, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < len(frame); i++ {
			if _, _, err := DecodeUDPPacket(frame[:i]); err == nil {
				t.Fatal("accepted truncated address")
			}
		}
		frame[2] = 1
		if _, _, err := DecodeUDPPacket(frame); err == nil {
			t.Fatal("accepted fragment")
		}
	}
	if a := ParseAddrString(strings.Repeat("x", 256) + ":1"); a != nil {
		t.Fatal("accepted oversized domain")
	}
	if _, _, err := DecodeUDPPacket([]byte{0, 0, 0, 42, 0, 0, 0}); err == nil {
		t.Fatal("accepted unknown ATYP")
	}
}
