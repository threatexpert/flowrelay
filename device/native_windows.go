package device

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Wintun normally drops a full send ring internally. Other resource errors
// are Win32 status codes, distinct from Go's portable errno constants.
func transientNativeIO(err error) bool {
	return transientIO(err) || errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) ||
		errors.Is(err, windows.ERROR_NOT_ENOUGH_MEMORY) || errors.Is(err, windows.ERROR_OUTOFMEMORY) ||
		errors.Is(err, windows.ERROR_NO_SYSTEM_RESOURCES)
}

const nativeOffset = 0
const defaultNativeMTU = 0 // Use Wintun's default.
