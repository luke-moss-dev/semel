//go:build !darwin || !cgo

package notaryipc

// NewDefaultClient returns an unreachable notary client on non-macOS platforms
// until the Linux TPM 2.0 AF_UNIX transport is enabled.
func NewDefaultClient() Client {
	return NewUnreachableClient(
		"hardware notary transport is not configured on this platform",
		"Install and start the platform Semel hardware notary service and retry.",
	)
}
