//go:build linux

package device

import (
	"errors"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// Pipes give the descriptor path a real poller wakeup on EOF and a real
// writev failure on peer close, without requiring a privileged TUN.
func TestFDLinkTerminalIO(t *testing.T) {
	for _, op := range []string{"read", "write", "close"} {
		t.Run(op, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			source, peer := r, w
			if op == "write" {
				source, peer = w, r
			}
			d := borrowSocket(t, int(source.Fd()), 1500).(*fdDevice)
			var want error
			switch op {
			case "read":
				d.Attach(make(frameSink, 1))
				peer.Close()
				want = io.EOF
			case "write":
				peer.Close()
				list := packetBatch(ipFrame(false, []byte("test")))
				defer list.DecRef()
				if n, err := d.WritePackets(list); n != 0 || err == nil {
					t.Fatalf("writev = %d, %v", n, err)
				}
				want = unix.EPIPE
			case "close":
				d.Attach(make(frameSink, 1))
				closeDevice(t, d)
			}
			got := until(t, d.LinkFailure(), "descriptor link notification")
			if !errors.Is(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			closeDevice(t, d)
			if err, ok := <-d.LinkFailure(); ok {
				t.Fatalf("duplicate event %v", err)
			}
		})
	}
}
