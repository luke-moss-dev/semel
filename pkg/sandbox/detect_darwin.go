//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
)

// hostMacOSProductVersion reads the macOS marketing version directly via sysctl
// kern.osproductversion (never uname -r, since macOS 26 reports Darwin 25.x).
func hostMacOSProductVersion() (string, error) {
	ver, err := syscall.Sysctl("kern.osproductversion")
	if err != nil {
		return "", fmt.Errorf("sysctl kern.osproductversion: %w", err)
	}
	return strings.TrimSpace(strings.TrimRight(ver, "\x00")), nil
}

// hostRosettaInstalled reports whether Rosetta for Linux runtime components exist on Apple Silicon.
func hostRosettaInstalled() bool {
	if runtime.GOARCH != "arm64" {
		return false
	}
	_, err := os.Stat("/Library/Apple/usr/libexec/oah/RosettaLinux")
	return err == nil
}
