//go:build (!darwin && !linux) || (darwin && !cgo)

package notaryipc

// NewDefaultClient returns an unreachable notary client on platforms without
// a native hardware notary transport configured.
func NewDefaultClient() Client {
	return NewUnreachableClient(
		"hardware notary transport is not configured on this platform",
		"Install and start the platform Semel hardware notary service and retry.",
	)
}
