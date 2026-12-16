//go:build !semel_ci_swtpm

package main

import "flag"

// allowSimulatedBackend always returns false in production builds so simulated
// or software-backed TPM devices are unconditionally rejected.
func allowSimulatedBackend() bool {
	return false
}

// registerExtraBackendFlags is a no-op in production builds.
func registerExtraBackendFlags(_ *flag.FlagSet) {}

// openExtraBackend is a no-op in production builds; only the kernel TPM device is supported.
func openExtraBackend() (TPMBackend, bool, error) {
	return nil, false, nil
}
