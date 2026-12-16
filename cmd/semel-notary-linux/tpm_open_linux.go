//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

func openHardwareTPM(devicePath string) (transport.TPMCloser, error) {
	path := devicePath
	if path == "" {
		path = DefaultTPMDevicePath
	}
	t, err := linuxtpm.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) ||
			errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) ||
			errors.Is(err, syscall.EPERM) || errors.Is(err, linuxtpm.ErrFileIsNotDevice) {
			return nil, fmt.Errorf("%w: %s: %v", ErrTPMMissing, path, err)
		}
		return nil, fmt.Errorf("%w: open %s: %v", ErrTPMMissing, path, err)
	}
	return t, nil
}
