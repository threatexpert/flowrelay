package flowrelay

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

type mappedUDPClient struct {
	addr     netip.AddrPort
	inbox    chan []byte
	ctx      context.Context
	stop     context.CancelCauseFunc
	activity udpActivity
}

type mappedUDPReply struct {
	client *mappedUDPClient
	data   []byte
}

func (s *Session) serveMappedUDP(ctx context.Context, socket *net.UDPConn, source netip.Addr, target netip.AddrPort) {
	ctx, cancel := context.WithCancel(ctx)
	clients := make(map[netip.AddrPort]*mappedUDPClient)
	var mu sync.Mutex
	var workers sync.WaitGroup
	defer func() {
		cancel()
		// A terminal read error can precede parent cancellation. Interrupt
		// the shared writer before joining it in that case too.
		socket.Close()
		workers.Wait()
	}()

	// Only the mapping owns the host socket. A host write under backpressure
	// must not hold a VM association open past its idle timeout.
	replies := make(chan mappedUDPReply, 32)
	workers.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case reply := <-replies:
				c := reply.client
				if c.ctx.Err() != nil {
					continue
				}
				if _, err := socket.WriteToUDPAddrPort(reply.data, c.addr); err != nil {
					c.stop(err)
					continue
				}
				c.activity.touch()
			}
		}
	})

	idle := udpIdleTimeout(s.ctx, target.Port())
	buf := datagrams.Get().(*[65535]byte)
	defer datagrams.Put(buf)
	for ctx.Err() == nil {
		n, addr, err := socket.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			if ctx.Err() == nil {
				s.report(err)
			}
			return
		}
		mu.Lock()
		client := clients[addr]
		if client == nil {
			if _, err := s.beginUDP(); err != nil {
				mu.Unlock()
				continue
			}
			flowCtx, stop := context.WithCancelCause(ctx)
			client = &mappedUDPClient{addr: addr, inbox: make(chan []byte, 8), ctx: flowCtx, stop: stop}
			clients[addr] = client
			workers.Go(func() {
				err := s.relayMappedUDPClient(client, source, target, idle, replies)
				stop(nil)
				mu.Lock()
				s.endUDP()
				delete(clients, addr)
				mu.Unlock()
				if err != nil && ctx.Err() == nil && err != errUDPIdle {
					s.report(err)
				}
			})
		}
		mu.Unlock()
		// Only this reader enqueues. Drop a datagram if this particular
		// sender has filled its queue, so other senders still make progress.
		if len(client.inbox) < cap(client.inbox) {
			client.inbox <- bytes.Clone(buf[:n])
		}
	}
}

func (s *Session) relayMappedUDPClient(client *mappedUDPClient, source netip.Addr, target netip.AddrPort, idle time.Duration, replies chan<- mappedUDPReply) error {
	conn, err := s.stack.DialGuestUDP(client.ctx, source, target)
	if err != nil {
		return err
	}
	client.activity.touch()
	var pumps sync.WaitGroup
	pumps.Go(func() {
		for {
			select {
			case <-client.ctx.Done():
				return
			case data := <-client.inbox:
				if _, err := conn.Write(data); err != nil {
					client.stop(err)
					return
				}
				client.activity.touch()
			}
		}
	})
	pumps.Go(func() {
		buf := datagrams.Get().(*[65535]byte)
		defer datagrams.Put(buf)
		for {
			n, err := conn.Read(buf[:])
			if err != nil {
				client.stop(err)
				return
			}
			select {
			case <-client.ctx.Done():
				return
			case replies <- mappedUDPReply{client: client, data: bytes.Clone(buf[:n])}:
			}
		}
	})
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for client.ctx.Err() == nil {
		select {
		case <-client.ctx.Done():
		case <-timer.C:
			if left := client.activity.remainingOrExpire(idle, client.stop); left > 0 {
				timer.Reset(left)
			}
		}
	}
	conn.Close()
	pumps.Wait()
	return context.Cause(client.ctx)
}
