//go:build linux

package main

import (
	"fmt"
	"net"
	"syscall"
)

// PeerCred holds kernel-verified caller process credentials retrieved via SO_PEERCRED.
type PeerCred struct {
	UID       uint32
	GID       uint32
	PID       int32
	Available bool
}

// readPeerCred reads kernel SO_PEERCRED credentials from an accepted AF_UNIX connection
// for structured local audit logging. Authorization relies on kernel DAC (0660
// semel-notary:semel) so users holding `semel` as a supplementary group are accepted.
func readPeerCred(conn net.Conn) (PeerCred, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCred{}, fmt.Errorf("unexpected connection type %T", conn)
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}

	var ucred *syscall.Ucred
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return PeerCred{}, ctrlErr
	}
	if sockErr != nil {
		return PeerCred{}, sockErr
	}
	return PeerCred{
		UID:       ucred.Uid,
		GID:       ucred.Gid,
		PID:       ucred.Pid,
		Available: true,
	}, nil
}
