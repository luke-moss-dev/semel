//go:build !darwin

package sandbox

import "errors"

func hostMacOSProductVersion() (string, error) {
	return "", errors.New("kern.osproductversion is only available on macOS")
}

func hostRosettaInstalled() bool {
	return false
}
