//go:build !darwin && !windows && !linux

package gui

import "fmt"

func enableSystemProxy(_ string, _ int) error {
	return fmt.Errorf("system proxy unsupported on this platform")
}

func disableSystemProxy() error { return nil }

func systemProxyPlatformNote() string { return "manual" }

func pickConfigFile(_ string) (string, error) { return "", errPickerUnavailable }

func openSystemURL(_ string) error { return fmt.Errorf("unsupported on this platform") }
