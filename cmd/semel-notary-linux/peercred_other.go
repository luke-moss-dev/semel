//go:build !linux

package main

import "net"

// PeerCred holds kernel-verified caller process credentials on Linux.
type PeerCred struct {
	UID       uint32
	GID       uint32
	PID       int32
	Available bool
}

func readPeerCred(_ net.Conn) (PeerCred, error) {
	return PeerCred{Available: false}, nil
}
