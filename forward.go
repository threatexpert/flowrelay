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

// ForwardUDP opens one association for one guest tuple. Successful forwarding
// in either direction renews the idle timeout. Only replies from the original
// target may be sent to the guest. After a successful dial, ForwardUDP closes
// both endpoints on exit. The caller must close guest if setup fails.
// The default idle timeout is one minute. With the ServeUDP context, the
// session's per-port overrides apply. Canceling ctx interrupts blocked I/O.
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
	idleTimeout := time.Minute
	overrides, _ := ctx.Value(udpIdleTimeoutsKey{}).(udpIdleTimeouts)
	if idle := overrides[dst.Port()]; idle > 0 {
		idleTimeout = idle
	}
	flowCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	activity := udpActivity{last: time.Now()}
	timer := time.NewTimer(idleTimeout)
	// Replace deadlines left over from setup; the flow timer now owns expiry.
	_ = guest.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})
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
			activity.touch()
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
			activity.touch()
		}
	}

	// Latch the first cause before interrupting I/O on the other half. The
	// coordinator owns the timer; a pump never resets it or closes a peer.
	finish := func(err error) {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			// An established association's own I/O timeout also ends it normally.
			err = errUDPIdle
		}
		stop(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() { finish(send()) })
	workers.Go(func() { finish(receive()) })
	for flowCtx.Err() == nil {
		select {
		case <-flowCtx.Done():
		case <-timer.C:
			if left := activity.remainingOrExpire(idleTimeout, stop); left > 0 {
				timer.Reset(left)
			}
		}
	}
	timer.Stop()
	// Wake a gonet write even if it was between observing WouldBlock and
	// registering its waiter when the endpoint closed. No deadlines are set
	// on the forwarding path.
	_ = guest.SetDeadline(time.Now())
	guest.Close()
	remote.Close()
	workers.Wait()
	if cause := context.Cause(flowCtx); cause != errUDPIdle {
		return cause
	}
	return nil
}

func samePeer(addr net.Addr, want netip.AddrPort) bool {
	if u, ok := addr.(*net.UDPAddr); ok {
		actual := u.AddrPort()
		return actual.Port() == want.Port() && actual.Addr().Unmap() == want.Addr()
	}
	return addr.String() == want.String()
}
