//go:build !windows && !darwin && !linux && !ttyonly

package gui

import "gioui.org/app"

func registerDesktopIntegration(_ []byte) {}

func ensureSingleInstance() bool { return false }

func hasNativeTray() bool { return false }

func handleNativeViewEvent(_ app.ViewEvent) {}

func showNativeWindow() {}

func hideNativeWindow() {}

func trimNativeProcessMemory() {}

func startNativeTray(_ *AppManager, _ func(), _ func()) {}

func notifyNativeTrayState(_ *AppManager) {}

func stopNativeTray() {}
