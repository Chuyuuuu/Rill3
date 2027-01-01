//go:build !windows && !darwin && !linux && !ttyonly

package gui

import "gioui.org/app"

func registerDesktopIntegration(_ []byte) {}

func ensureSingleInstance() bool { return false }

func hasNativeTray() bool { return false }

func setNativeSilentStartup(_ bool) {}

func prepareNativeWindowShow() {}

func isNativeWindowDrawable() bool { return true }

func setNativeWindowVisibleCallback(_ func()) {}

func handleNativeViewEvent(_ app.ViewEvent) {}

func showNativeWindow() {}

func trimNativeProcessMemory() {}

func startNativeTray(_ *AppManager, _ func(), _ func()) {}

func notifyNativeTrayState(_ *AppManager) {}

func stopNativeTray() {}
