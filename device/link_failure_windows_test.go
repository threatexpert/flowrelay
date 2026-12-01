package device

import (
	"fmt"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWintunResourcePressure(t *testing.T) {
	for _, err := range []error{windows.ERROR_BUFFER_OVERFLOW, windows.ERROR_NOT_ENOUGH_MEMORY, windows.ERROR_OUTOFMEMORY, windows.ERROR_NO_SYSTEM_RESOURCES} {
		if !transientNativeIO(fmt.Errorf("driver: %w", err)) {
			t.Errorf("Wintun resource error classified as fatal: %v", err)
		}
	}
	if transientNativeIO(windows.ERROR_INVALID_HANDLE) {
		t.Fatal("invalid Wintun handle classified as temporary")
	}
}
