//go:build windows || darwin

package device

import (
	"errors"
	"io"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Each call takes its next driver result from the corresponding channel.
type faultTUN struct {
	*memoryTUN
	reads  chan error
	writes chan error
}

func (f *faultTUN) Read(b [][]byte, sizes []int, offset int) (int, error) {
	select {
	case err := <-f.reads:
		if err != nil {
			return 0, err
		}
		return f.memoryTUN.Read(b, sizes, offset)
	case <-f.done:
		return 0, io.EOF
	}
}
func (f *faultTUN) Write(b [][]byte, offset int) (int, error) {
	select {
	case err := <-f.writes:
		if err != nil {
			return 0, err
		}
		return f.memoryTUN.Write(b, offset)
	case <-f.done:
		return 0, io.ErrClosedPipe
	}
}

func TestNativeLinkFailure(t *testing.T) {
	for _, op := range []string{"read", "write", "close"} {
		t.Run(op, func(t *testing.T) {
			f := &faultTUN{newMemoryTUN(), make(chan error, 3), make(chan error, 3)}
			d, err := newNativeDevice(f)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close(); d.Wait() })
			p := readProbe{t, make(chan []byte, 1)}
			d.Attach(p)
			// Both directions must still deliver following a temporary shortage.
			f.reads <- syscall.EAGAIN
			f.reads <- nil
			f.input <- []byte{0x60}
			select {
			case <-p.packets:
			case <-time.After(2 * time.Second):
				t.Fatal("transient read stopped link")
			}
			send := func() {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{0x60})})
				defer pkt.DecRef()
				var list stack.PacketBufferList
				list.PushBack(pkt)
				if n, err := d.WritePackets(list); n != 1 || err != nil {
					t.Fatalf("write = %d, %v", n, err)
				}
			}
			f.writes <- syscall.ENOBUFS
			f.writes <- nil
			send()
			send()
			select {
			case <-f.output:
			case <-time.After(2 * time.Second):
				t.Fatal("transient write stopped link")
			}
			want := errors.New("driver unavailable")
			switch op {
			case "read":
				f.reads <- want
			case "write":
				f.writes <- want
				send()
			case "close":
				d.Close()
			}
			select {
			case err, ok := <-d.LinkFailure():
				if op == "close" {
					if ok {
						t.Fatalf("intentional close reported %v", err)
					}
				} else if !ok || !errors.Is(err, want) {
					t.Fatalf("terminal event = %v, %v", err, ok)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing link signal")
			}
			d.Close()
			d.Wait()
			if err, ok := <-d.LinkFailure(); ok {
				t.Fatalf("duplicate event %v", err)
			}
		})
	}
}
