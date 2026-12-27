//go:build !unix

package main

import (
	"context"
	"errors"
	"net"
)

func startTunFDServer(_ context.Context, _ string, _ *AndroidEngine) (net.Listener, error) {
	return nil, errors.New("TUN SCM_RIGHTS server is only supported on Unix/Android")
}
