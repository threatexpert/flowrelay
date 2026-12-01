//go:build windows || darwin || linux

package device

import (
	"errors"
	"sync"
	"syscall"
	"time"
)

// Stop and both I/O directions can race. The first terminal event owns the
// notification. An intentional close records nil before interrupting any I/O.
type linkStatus struct {
	once    sync.Once
	failure chan error
}

func newLinkStatus() linkStatus { return linkStatus{failure: make(chan error, 1)} }

func (s *linkStatus) LinkFailure() <-chan error { return s.failure }

func (s *linkStatus) finish(err error) {
	s.once.Do(func() {
		if err != nil {
			s.failure <- err
		}
		close(s.failure)
	})
}

func transientIO(err error) bool {
	return errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}

// Native readers normally wait inside the driver or Go's poller. Avoid a
// tight retry loop if the OS repeatedly reports a temporary shortage.
func waitForReadRetry(err error) {
	if !errors.Is(err, syscall.EINTR) {
		time.Sleep(5 * time.Millisecond)
	}
}
