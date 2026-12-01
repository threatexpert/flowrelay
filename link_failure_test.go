package flowrelay_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/threatexpert/flowrelay"
	"github.com/threatexpert/flowrelay/socks5"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type reportingLink struct {
	*channel.Endpoint
	failed chan error
}

func (l *reportingLink) LinkFailure() <-chan error { return l.failed }

func startTestLink(t *testing.T, ctx context.Context, link stack.LinkEndpoint) *flowrelay.Session {
	t.Helper()
	out, err := socks5.New("127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	session, err := flowrelay.Start(ctx, flowrelay.Config{Link: link, Outbound: out})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Close)
	return session
}

func receiveFailure(t *testing.T, ch <-chan error) (error, bool) {
	t.Helper()
	select {
	case err, ok := <-ch:
		return err, ok
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the session link signal")
		return nil, false
	}
}

func TestLinkFailureAfterStart(t *testing.T) {
	link := &reportingLink{channel.New(8, 1500, ""), make(chan error, 2)}
	failure := errors.New("device disappeared")
	// A driver can already have failed during stack attachment.
	link.failed <- failure
	link.failed <- errors.New("second error")
	s := startTestLink(t, context.Background(), link)
	if err, ok := receiveFailure(t, s.LinkFailure()); !ok || !errors.Is(err, failure) {
		t.Fatalf("link signal = %v, %v", err, ok)
	}
	s.Close()
	if err, ok := receiveFailure(t, s.LinkFailure()); ok {
		t.Fatalf("duplicate terminal error %v", err)
	}
}

func TestLinkFailureIntentionalStop(t *testing.T) {
	for _, link := range []stack.LinkEndpoint{
		channel.New(8, 1500, ""),
		&reportingLink{channel.New(8, 1500, ""), make(chan error)},
	} {
		ctx, stop := context.WithCancel(context.Background())
		s := startTestLink(t, ctx, link)
		stop()
		if err, ok := receiveFailure(t, s.LinkFailure()); ok {
			t.Fatalf("parent cancellation reported %v", err)
		}
		s.Close()
	}
}

func TestLinkFailureCloseRace(t *testing.T) {
	failure := errors.New("driver read error")
	for i := 0; i < 24; i++ {
		link := &reportingLink{channel.New(8, 1500, ""), make(chan error, 1)}
		s := startTestLink(t, context.Background(), link)
		var calls sync.WaitGroup
		calls.Go(func() { link.failed <- failure })
		calls.Go(s.Close)
		calls.Wait()
		if err, ok := receiveFailure(t, s.LinkFailure()); ok {
			if !errors.Is(err, failure) {
				t.Fatalf("unexpected error %v", err)
			}
			if err, ok := receiveFailure(t, s.LinkFailure()); ok {
				t.Fatalf("second error %v", err)
			}
		}
	}
}
