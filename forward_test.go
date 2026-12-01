package flowrelay_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/socks5"
)

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	a, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	for _, c := range []*net.TCPConn{a, b} {
		c.SetDeadline(time.Now().Add(10 * time.Second))
	}
	return a, b
}

func TestHalfClosePreservesResponseAfterUpload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, guest := tcpPair(t)
	remote, server := tcpPair(t)
	payload := bytes.Repeat([]byte("flowrelay-integrity-test"), 32768)
	done := make(chan error, 1)
	go func() { done <- flowrelay.RelayTCP(ctx, guest, remote) }()
	handled := make(chan error, 1)
	go func() {
		h := sha256.New()
		_, err := io.Copy(h, server)
		if err == nil {
			_, err = server.Write(h.Sum(nil))
		}
		server.CloseWrite()
		handled <- err
	}()
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(client)
	want := sha256.Sum256(payload)
	if err != nil || !bytes.Equal(got, want[:]) {
		t.Fatalf("after half-close: hash %x, error %v", got, err)
	}
	if err := <-handled; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDatagramBoundariesAcrossMTU(t *testing.T) {
	proxy, err := socks5.New(socksEndpoint(t, 0x5a))
	if err != nil {
		t.Fatal(err)
	}
	conn := newGuest(t, proxy).dial(t, false)
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 65000)
	for _, size := range []int{2, 512, 1400, 4096, 16384, 128} {
		payload := bytes.Repeat([]byte{byte(size % 251)}, size)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(buf)
		payload[size-1] = 0x5a
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("datagram size %d: received %d bytes, err %v", size, n, err)
		}
	}
}
