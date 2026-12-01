package device

// NativeTun uses four bytes of headroom to read and write the utun family header.
const nativeOffset = 4
const defaultNativeMTU = 1500
