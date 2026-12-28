//go:build darwin && !ttyonly

package gui

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework UniformTypeIdentifiers

#include <stdint.h>
#include <stdlib.h>

void macAttachView(uintptr_t nsViewPtr);
void macDetachView(void);
void macSetupTray(void);
void macUpdateTray(int connected, int sysProxyOn, const char *nodeC, const char *addrC);
void macRemoveTray(void);
void macShowWindow(void);
void macHideWindow(void);
void macCopyString(const char *s);
char *macPickJSONFile(const char *initDirC);
*/
import "C"

import (
	"sync"
	"unsafe"

	"gioui.org/app"
)

var (
	macTrayMu   sync.Mutex
	macTrayMgr  *AppManager
	macTrayShow func()
	macTrayQuit func()
)

func registerDesktopIntegration(_ []byte) {}

func ensureSingleInstance() bool { return false }

func hasNativeTray() bool { return true }

func handleNativeViewEvent(ev app.ViewEvent) {
	if ae, ok := ev.(app.AppKitViewEvent); ok {
		if ae.Valid() {
			C.macAttachView(C.uintptr_t(ae.View))
		} else {
			C.macDetachView()
		}
	}
}

func trimNativeProcessMemory() {}

func showNativeWindow() {
	C.macShowWindow()
}

func hideNativeWindow() {
	C.macHideWindow()
}

func startNativeTray(mgr *AppManager, onShow func(), onQuit func()) {
	macTrayMu.Lock()
	macTrayMgr = mgr
	macTrayShow = onShow
	macTrayQuit = onQuit
	macTrayMu.Unlock()
	C.macSetupTray()
	notifyNativeTrayState(mgr)
}

func notifyNativeTrayState(mgr *AppManager) {
	if mgr == nil {
		return
	}
	st := mgr.BuildState()
	cNode := C.CString(st.ActiveNode)
	defer C.free(unsafe.Pointer(cNode))
	addr := st.ActiveListen
	if addr == "" {
		addr = st.Settings.Listen
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}
	cAddr := C.CString(addr)
	defer C.free(unsafe.Pointer(cAddr))

	conn, sp := C.int(0), C.int(0)
	if st.Connected {
		conn = 1
	}
	if st.SysProxyOn {
		sp = 1
	}
	C.macUpdateTray(conn, sp, cNode, cAddr)
}

func stopNativeTray() {
	C.macRemoveTray()
}

//export goMacTrayAction
func goMacTrayAction(action C.int) {
	macTrayMu.Lock()
	mgr := macTrayMgr
	showFn := macTrayShow
	quitFn := macTrayQuit
	macTrayMu.Unlock()

	switch int(action) {
	case 1:
		if showFn != nil {
			showFn()
		}
	case 2:
		if mgr != nil {
			go func() {
				st := mgr.BuildState()
				if st.Connected {
					mgr.Disconnect()
				} else {
					_ = mgr.Connect(st.ActiveNode, st.Settings.Mode)
				}
			}()
		}
	case 3:
		if mgr != nil {
			go func() {
				st := mgr.BuildState()
				_ = mgr.SetSystemProxy(!st.SysProxyOn)
			}()
		}
	case 4:
		if mgr != nil {
			st := mgr.BuildState()
			addr := st.ActiveListen
			if addr == "" {
				addr = st.Settings.Listen
			}
			if addr == "" {
				addr = "127.0.0.1:18780"
			}
			cStr := C.CString(addr)
			defer C.free(unsafe.Pointer(cStr))
			C.macCopyString(cStr)
		}
	case 5:
		if quitFn != nil {
			go quitFn()
		}
	}
}

func pickConfigFile(initialDir string) (string, error) {
	var cDir *C.char
	if initialDir != "" {
		cDir = C.CString(initialDir)
		defer C.free(unsafe.Pointer(cDir))
	}
	res := C.macPickJSONFile(cDir)
	if res == nil {
		return "", nil
	}
	defer C.free(unsafe.Pointer(res))
	return C.GoString(res), nil
}
