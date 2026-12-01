package device

import (
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

// OpenBorrowedFD opens a Linux or Android layer-three link from a caller-owned
// descriptor. The caller must keep fd open until this call returns. The device
// owns a close-on-exec duplicate, which is released on error or Device.Close.
// Both descriptors share file status flags. Opening enables nonblocking I/O;
// keep it enabled while the device is active.
func OpenBorrowedFD(fd int, mtu uint32) (Device, error) {
	owned, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("device: duplicate descriptor %d: %w", fd, err)
	}
	dev, err := takeFD(owned, strconv.Itoa(owned), mtu)
	if err != nil {
		_ = unix.Close(owned)
		return nil, err
	}
	return dev, nil
}
