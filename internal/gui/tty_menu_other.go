//go:build !linux && !darwin

package gui

import "fmt"

func shouldAutoTTY(_, _ bool) bool { return false }

func handleCLISubcommand(_ []string, _ string, _ string, _ AppSettings) (bool, error) {
	return false, nil
}

func runDaemonMode(_ string, _ string, _ AppSettings) error {
	return fmt.Errorf("daemon mode is only supported on Linux and macOS")
}

func runTTYMenu(_ *AppManager) error {
	return fmt.Errorf("TTY interactive menu is only supported on Linux and macOS")
}
