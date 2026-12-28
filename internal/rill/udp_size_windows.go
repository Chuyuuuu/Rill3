package rill

import "golang.org/x/sys/windows"

func init() {
	udpSizeError = windows.WSAEMSGSIZE
}
