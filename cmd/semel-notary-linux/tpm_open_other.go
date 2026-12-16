//go:build !linux

package main

import (
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
)

func openHardwareTPM(devicePath string) (transport.TPMCloser, error) {
	path := devicePath
	if path == "" {
		path = DefaultTPMDevicePath
	}
	return nil, fmt.Errorf("%w: Linux TPM device %s is unavailable on this operating system", ErrTPMMissing, path)
}
