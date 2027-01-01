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
void macPrepareShowWindow(void);
void macSetSilentStartup(int silent);
int  macIsWindowDrawable(void);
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
	macTrayMu         sync.Mutex
	macTrayMgr        *AppManager
	macTrayShow       func()
	macTrayQuit       func()
	macTrayInvalidate func()
	macLastTrayValid  bool
	macLastTraySnap   trayStateSnapshot
)

func registerDesktopIntegration(_ []byte) {}

func ensureSingleInstance() bool { return false }

func hasNativeTray() bool { return true }

func setNativeSilentStartup(silent bool) {
	if silent {
		C.macSetSilentStartup(1)
	} else {
		C.macSetSilentStartup(0)
	}
}

func prepareNativeWindowShow() {
	C.macPrepareShowWindow()
}

func isNativeWindowDrawable() bool {
	return C.macIsWindowDrawable() != 0
}

func setNativeWindowVisibleCallback(fn func()) {
	macTrayMu.Lock()
	macTrayInvalidate = fn
	macTrayMu.Unlock()
}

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

func startNativeTray(mgr *AppManager, onShow func(), onQuit func()) {
	macTrayMu.Lock()
	macTrayMgr = mgr
	macTrayShow = onShow
	macTrayQuit = onQuit
	macLastTrayValid = false
	macTrayMu.Unlock()
	C.macSetupTray()
	notifyNativeTrayState(mgr)
}

func notifyNativeTrayState(mgr *AppManager) {
	if mgr == nil {
		return
	}
	snap := mgr.traySnapshot()

	// Deduplicate in Go before touching cgo or dispatch_get_main_queue() so
	// 1 Hz traffic sampling never floods the AppKit main RunLoop in background.
	macTrayMu.Lock()
	if macLastTrayValid && macLastTraySnap == snap {
		macTrayMu.Unlock()
		return
	}
	macLastTraySnap = snap
	macLastTrayValid = true
	macTrayMu.Unlock()

	cNode := C.CString(snap.ActiveNode)
	defer C.free(unsafe.Pointer(cNode))
	cAddr := C.CString(snap.Addr)
	defer C.free(unsafe.Pointer(cAddr))

	conn, sp := C.int(0), C.int(0)
	if snap.Connected {
		conn = 1
	}
	if snap.SysProxyOn {
		sp = 1
	}
	C.macUpdateTray(conn, sp, cNode, cAddr)
}

func stopNativeTray() {
	macTrayMu.Lock()
	macLastTrayValid = false
	macTrayMu.Unlock()
	C.macRemoveTray()
}

//export goMacWindowVisible
func goMacWindowVisible() {
	macTrayMu.Lock()
	fn := macTrayInvalidate
	macTrayMu.Unlock()
	if fn != nil {
		go fn()
	}
}

//export goMacTrayAction
func goMacTrayAction(action C.int) {
	macTrayMu.Lock()
	mgr := macTrayMgr
	showFn := macTrayShow
	quitFn := macTrayQuit
	macTrayMu.Unlock()

	// Never acquire AppManager / GUI mutexes synchronously on the AppKit main thread.
	switch int(action) {
	case 1:
		if showFn != nil {
			go showFn()
		}
	case 2:
		if mgr != nil {
			go func() {
				snap := mgr.traySnapshot()
				if snap.Connected {
					mgr.Disconnect()
				} else {
					_ = mgr.Connect(snap.ActiveNode, snap.Mode)
				}
			}()
		}
	case 3:
		if mgr != nil {
			go func() {
				snap := mgr.traySnapshot()
				_ = mgr.SetSystemProxy(!snap.SysProxyOn)
			}()
		}
	case 4:
		if mgr != nil {
			go func() {
				snap := mgr.traySnapshot()
				cStr := C.CString(snap.Addr)
				defer C.free(unsafe.Pointer(cStr))
				C.macCopyString(cStr)
			}()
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
