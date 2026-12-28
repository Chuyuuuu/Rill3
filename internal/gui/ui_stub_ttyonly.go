//go:build ttyonly

package gui

import (
	"fmt"
	"os"
)

func runNativeGUI(mgr *AppManager, _ bool, _ bool) {
	if err := runTTYMenu(mgr); err != nil {
		fmt.Fprintf(os.Stderr, "TTY 菜单错误: %v\n", err)
		os.Exit(1)
	}
}
