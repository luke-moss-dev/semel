//go:build semel_ci_swtpm

package main

// allowSimulatedBackend enables CI test builds to run against a software TPM 2.0 emulator.
func allowSimulatedBackend() bool {
	return true
}
