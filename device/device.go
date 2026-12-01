// Package device opens the layer-three links used by desktop and Android VPNs.
// Callers configure addresses, routes and DNS on the host.
package device

import (
	"errors"
	"fmt"
	"strings"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Device is an owned link with a system interface name (or descriptor number).
// Close releases its resources and interrupts idle reads. It is idempotent.
type Device interface {
	stack.LinkEndpoint
	Name() string
}

// Open accepts tun://name and, on Linux or Android, fd://number. For fd://,
// ownership of the descriptor transfers to the device only on success.
// The device is intended for a single stack lifetime.
func Open(spec string, mtu uint32) (Device, error) {
	kind, name, ok := strings.Cut(spec, "://")
	if !ok || name == "" || strings.ContainsAny(name, "/?#\x00") {
		return nil, errors.New("device: expected tun://name or fd://number")
	}
	if mtu > 65535 {
		return nil, fmt.Errorf("device: MTU %d exceeds the maximum IP packet size", mtu)
	}
	return open(kind, name, mtu)
}
