//go:build linux

package notaryipc

import (
	"os"
	"strings"
)

// NewDefaultClient returns the Linux AF_UNIX NotaryRPC v1 client, honoring
// SEMEL_NOTARY_SOCKET when set and defaulting to /run/semel/notary.sock.
func NewDefaultClient() Client {
	sock := strings.TrimSpace(os.Getenv(EnvNotarySocket))
	if sock == "" {
		sock = DefaultLinuxSocketPath
	}
	return NewUnixClient(sock)
}
