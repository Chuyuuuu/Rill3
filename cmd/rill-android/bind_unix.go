//go:build unix

package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// androidBindSocket transfers a freshly created UDP/TCP socket fd to Android's RillVpnService
// over a filesystem LocalSocket via SCM_RIGHTS so VpnService can call Network.bindSocket(fd)
// without root privileges (enabling simultaneous Wi-Fi + Cellular 5G multihoming!).
// Wire protocol:
//   Client -> Service: [nameLen u8][name UTF-8 bytes] + SCM_RIGHTS([fd])
//   Service -> Client: [status u8] (1 = bound OK, 0 = failed)
func androidBindSocket(sockPath, ifaceName string, fd uintptr) error {
	if sockPath == "" || ifaceName == "" {
		return errors.New("android bind: empty socket path or interface name")
	}
	if len(ifaceName) > 120 {
		ifaceName = ifaceName[:120]
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	msg := make([]byte, 1+len(ifaceName))
	msg[0] = byte(len(ifaceName))
	copy(msg[1:], ifaceName)
	rights := syscall.UnixRights(int(fd))
	if _, _, err := conn.WriteMsgUnix(msg, rights, nil); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := conn.Read(ack[:]); err != nil {
		return err
	}
	if ack[0] != 1 {
		return fmt.Errorf("android bind socket to %q rejected", ifaceName)
	}
	return nil
}
