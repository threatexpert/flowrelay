package flowrelay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/threatexpert/flowrelay/core/adapter"
)

// RelayTCP copies both halves of an established stream. A FIN allows the
// reverse stream up to one minute to complete. The caller owns both conns.
func RelayTCP(ctx context.Context, guest, remote net.Conn) error {
	interrupt := func() { guest.Close(); remote.Close() }
	unwatch := context.AfterFunc(ctx, interrupt)
	defer unwatch()

	results := make(chan error, 2)
	pump := func(input, output net.Conn) {
		_, err := io.Copy(output, input)
		if err == nil {
			// Propagate FIN while the other half can still carry a response.
			if w, ok := output.(interface{ CloseWrite() error }); ok {
				err = w.CloseWrite()
			}
		}
		results <- err
	}
	go pump(guest, remote)
	go pump(remote, guest)
	first := <-results
	if first != nil {
		interrupt()
		return errors.Join(first, <-results)
	}
	drain := time.NewTimer(time.Minute)
	defer drain.Stop()
	select {
	case err := <-results:
		return err
	case <-drain.C:
		interrupt()
		return errors.Join(context.DeadlineExceeded, <-results)
	}
}

var datagrams = sync.Pool{New: func() any { return new([65535]byte) }}

// ForwardUDP opens one association for one guest tuple. Reads from either
// direction keep both sides alive; only replies from the original target may
// be sent to the guest. The caller owns guest and this function owns the
// association. The default idle timeout is one minute. When invoked with the
// ServeUDP context, the session's per-port overrides apply. Canceling ctx
// interrupts blocked I/O.
func ForwardUDP(ctx context.Context, guest adapter.UDPConn, out Outbound) error {
	src, dst := addresses(guest.ID())
	remote, err := out.DialUDP(ctx, src, dst)
	if err != nil {
		if remote != nil {
			remote.Close()
		}
		return err
	}
	if remote == nil {
		return errors.New("flowrelay: outbound returned nil UDP association")
	}
	defer remote.Close()
	stop := context.AfterFunc(ctx, func() { guest.Close(); remote.Close() })
	defer stop()
	idleTimeout := time.Minute
	overrides, _ := ctx.Value(udpIdleTimeoutsKey{}).(udpIdleTimeouts)
	if idle := overrides[dst.Port()]; idle > 0 {
		idleTimeout = idle
	}
	// An earlier refresh must never overwrite a deadline from the other pump.
	var refreshMu sync.Mutex
	refresh := func() {
		refreshMu.Lock()
		defer refreshMu.Unlock()
		deadline := time.Now().Add(idleTimeout)
		_ = guest.SetDeadline(deadline)
		_ = remote.SetDeadline(deadline)
	}
	refresh()
	peer := net.UDPAddrFromAddrPort(dst)
	send := func() error {
		buf := datagrams.Get().(*[65535]byte)
		defer datagrams.Put(buf)
		for {
			n, err := guest.Read(buf[:])
			if err != nil {
				return err
			}
			if _, err = remote.WriteTo(buf[:n], peer); err != nil {
				return err
			}
			refresh()
		}
	}
	receive := func() error {
		buf := datagrams.Get().(*[65535]byte)
		defer datagrams.Put(buf)
		for {
			n, from, err := remote.ReadFrom(buf[:])
			if err != nil {
				return err
			}
			if from != nil && !samePeer(from, dst) {
				continue
			}
			if _, err = guest.Write(buf[:n]); err != nil {
				return err
			}
			refresh()
		}
	}
	// Either a failed control connection or an idle flow releases the other
	// worker immediately (including a blocked guest read).
	done := make(chan error, 2)
	go func() { done <- send() }()
	go func() { done <- receive() }()
	first := <-done
	guest.Close()
	remote.Close()
	<-done
	var timeout net.Error
	if errors.As(first, &timeout) && timeout.Timeout() {
		return nil
	}
	return first
}

func samePeer(addr net.Addr, want netip.AddrPort) bool {
	if u, ok := addr.(*net.UDPAddr); ok {
		actual := u.AddrPort()
		return actual.Port() == want.Port() && actual.Addr().Unmap() == want.Addr()
	}
	return addr.String() == want.String()
}
