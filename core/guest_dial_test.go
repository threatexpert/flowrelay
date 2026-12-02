package core_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay/core"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

func TestGuestDialLifecycle(t *testing.T) {
	link := channel.New(8, 1500, "")
	engine, err := core.Open(&core.Config{
		LinkEndpoint: link, TransportHandler: make(ipv4Flows, 1),
		DeferredTCP: &core.DeferredTCPConfig{Disabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	shutdown := func() { link.Close(); engine.Close(); engine.Wait() }
	t.Cleanup(shutdown)
	// An IPv4-mapped source is part of the same address family as this guest.
	source := netip.MustParseAddr("::ffff:192.0.2.1")
	target := netip.MustParseAddrPort("192.0.2.9:443")
	wait, cancelWait := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelWait()

	startHandshake := func(ctx context.Context) <-chan error {
		t.Helper()
		result := make(chan error, 1)
		go func() {
			c, err := engine.DialGuestTCP(ctx, source, target)
			if c != nil {
				t.Error("failed dial returned a connection")
			}
			result <- err
		}()
		for {
			pkt := link.ReadContext(wait)
			if pkt == nil {
				t.Fatal("pending handshake sent no SYN")
			}
			syn := pkt.TransportProtocolNumber == header.TCPProtocolNumber &&
				header.TCP(pkt.TransportHeader().Slice()).Flags()&header.TCPFlagSyn != 0
			pkt.DecRef()
			if syn {
				return result
			}
		}
	}
	check := func(result <-chan error, want error) {
		t.Helper()
		select {
		case err := <-result:
			if !errors.Is(err, want) {
				t.Fatalf("dial error = %v, want %v", err, want)
			}
		case <-wait.Done():
			t.Fatal("pending dial did not return")
		}
	}

	ctx, cancel := context.WithCancel(wait)
	result := startHandshake(ctx)
	cancel()
	check(result, context.Canceled)

	udpCtx, cancelUDP := context.WithCancel(wait)
	datagrams, err := engine.DialGuestUDP(udpCtx, source, target)
	cancelUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer datagrams.Close()
	if _, err := datagrams.Write([]byte("probe")); err != nil {
		t.Fatalf("canceling the dial context ended the UDP socket: %v", err)
	}
	readDone := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := datagrams.Read(b[:])
		readDone <- err
	}()

	result = startHandshake(wait)
	shutdown()
	check(result, net.ErrClosed)
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("pending UDP read returned without an error")
		}
	case <-wait.Done():
		t.Fatal("pending UDP read survived shutdown")
	}
}
