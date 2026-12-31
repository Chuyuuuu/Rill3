//go:build !unix

package main

import "errors"

func androidBindSocket(_, _ string, _ uintptr) error {
	return errors.New("android socket binding requires unix")
}
