package flowrelay_test

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func socksEndpoint(t testing.TB, marker byte) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	clients := make(map[net.Conn]bool)
	closed := false
	t.Cleanup(func() {
		ln.Close()
		udp.Close()
		mu.Lock()
		closed = true
		for c := range clients {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 11 {
				continue
			}
			buf[n-1] = marker
			udp.WriteTo(buf[:n], addr)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				c.Close()
				return
			}
			clients[c] = true
			wg.Add(1)
			mu.Unlock()
			go func() {
				defer wg.Done()
				defer func() { c.Close(); mu.Lock(); delete(clients, c); mu.Unlock() }()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var greeting [2]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, int(greeting[1]))); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				var request [10]byte // Tests use IPv4 destinations.
				if _, err := io.ReadFull(c, request[:]); err != nil {
					return
				}
				if request[0] != 5 || request[3] != 1 {
					return
				}
				port := udp.LocalAddr().(*net.UDPAddr).Port
				if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}); err != nil {
					return
				}
				if request[1] == 3 {
					c.SetDeadline(time.Time{}) // Keep the association open until its owner closes it.
					io.Copy(io.Discard, c)
					return
				}
				var b [1]byte
				for {
					if _, err := io.ReadFull(c, b[:]); err != nil {
						return
					}
					if _, err := c.Write([]byte{marker}); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "socks5://" + ln.Addr().String()
}
