//go:build unix

package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"os"
	"syscall"
)

// startTunFDServer listens on a filesystem Unix domain socket so Android's VpnService
// can transfer the TUN ParcelFileDescriptor cleanly via LocalSocket + SCM_RIGHTS.
// Wire message: 1 byte cmd (1=attach, 2=detach) + optional 2-byte big-endian MTU.
// Reply: 1 byte (1=OK, 0=error).
func startTunFDServer(ctx context.Context, sockPath string, eng *AndroidEngine) (net.Listener, error) {
	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0600)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	go func() {
		for {
			uc, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go handleTunFDConn(uc, eng)
		}
	}()
	return ln, nil
}

func handleTunFDConn(uc *net.UnixConn, eng *AndroidEngine) {
	defer uc.Close()
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil || n == 0 {
		_, _ = uc.Write([]byte{0})
		return
	}

	cmd := buf[0]
	if cmd == 2 {
		eng.DetachTUN()
		_, _ = uc.Write([]byte{1})
		return
	}

	mtu := uint32(tunMTU)
	if n >= 3 {
		if m := uint32(binary.BigEndian.Uint16(buf[1:3])); m >= 1280 && m <= 9000 {
			mtu = m
		}
	}

	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		log.Printf("TUN SCM_RIGHTS parse error: %v", err)
		_, _ = uc.Write([]byte{0})
		return
	}
	var tunFD int = -1
	for _, m := range msgs {
		fds, ferr := syscall.ParseUnixRights(&m)
		if ferr == nil && len(fds) > 0 {
			tunFD = fds[0]
			for _, extra := range fds[1:] {
				_ = syscall.Close(extra)
			}
			break
		}
	}
	if tunFD < 0 {
		log.Printf("TUN handoff missing fd")
		_, _ = uc.Write([]byte{0})
		return
	}

	f := os.NewFile(uintptr(tunFD), "android-tun")
	if err := eng.AttachTUN(f, mtu); err != nil {
		_ = f.Close()
		log.Printf("attach TUN failed: %v", err)
		_, _ = uc.Write([]byte{0})
		return
	}
	_, _ = uc.Write([]byte{1})
}
