package flowrelay_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/socks5"
)

// One operation is one datagram sent across both gVisor stacks to a loopback
// SOCKS5 UDP relay and its reply delivered back to the guest. The window
// controls how many requests the guest sends before reading their replies.
func BenchmarkForwardUDPRoundTrip(b *testing.B) {
	for _, size := range []int{64, 1200} {
		for _, window := range []int{1, 16} {
			b.Run(fmt.Sprintf("%dB/window%d", size, window), func(b *testing.B) {
				const marker = 0x5a
				proxy, err := socks5.New(socksEndpoint(b, marker))
				if err != nil {
					b.Fatal(err)
				}
				conn := newGuest(b, proxy).dial(b, false)
				request, reply := make([]byte, size), make([]byte, size+1)
				send := func() {
					if n, err := conn.Write(request); n != size || err != nil {
						b.Fatalf("write: got %d bytes, error %v", n, err)
					}
				}
				receive := func() {
					if n, err := conn.Read(reply); err != nil || n != size || reply[size-1] != marker {
						b.Fatalf("reply: got %d bytes, error %v, marker %#x", n, err, reply[size-1])
					}
				}
				// Establish the association before measuring. Bound the wait if
				// the local proxy or packet path drops a benchmark datagram.
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					b.Fatal(err)
				}
				send()
				receive()
				b.SetBytes(int64(2 * size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; {
					// Refresh the guest benchmark socket occasionally so a long
					// benchmark can continue while a stuck read still fails.
					if i%1024 == 0 {
						if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
							b.Fatal(err)
						}
					}
					count := min(window, b.N-i)
					for range count {
						send()
					}
					for range count {
						receive()
					}
					i += count
				}
			})
		}
	}
}
