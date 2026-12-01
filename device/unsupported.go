//go:build !linux && !windows && !darwin

package device

import "errors"

func open(string, string, uint32) (Device, error) {
	return nil, errors.New("device: no system TUN adapter for this OS")
}
