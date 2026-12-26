//go:build windows && !ttyonly

package gui

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"gioui.org/app"
	"golang.org/x/sys/windows"
)

const (
	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmQueryEndSess  = 0x0011
	wmEndSession    = 0x0016
	wmSetIcon       = 0x0080
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B
	wmApp           = 0x8000
	wmAppTrayEvent  = wmApp + 1
	wmAppOpenUI     = wmApp + 2
	wmAppUpdateTip  = wmApp + 3

	iconSmall = 0
	iconBig   = 1

	swHide    = 0
	swShow    = 5
	swRestore = 9

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	imageIcon       = 1
	lrDefaultSize   = 0x00000040
	lrShared        = 0x00008000
	smCxSmIcon      = 49
	smCySmIcon      = 50
	idiApplication  = 32512
	wsOverlappedWin = 0x00CF0000
	cwUseDefault    = 0x80000000

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfDisabled  = 0x00000002
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmNonotify    = 0x0080
	tpmReturnCmd   = 0x0100

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	menuOpenUI      = 1001
	menuToggleConn  = 1002
	menuToggleProxy = 1003
	menuCopyAddr    = 1004
	menuQuit        = 1005

	trayClassName = "RillDesktopTrayWindowClass"
	trayMutexName = "Local\\RillDesktopGUI_SingleInstance_v3"
)

type winPoint struct {
	X int32
	Y int32
}

type winWndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winMsg struct {
	hWnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

type winNotifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

// Compile-time Win32 x64 ABI struct size assertions.
var (
	_ [80]byte  = [unsafe.Sizeof(winWndClassExW{})]byte{}
	_ [976]byte = [unsafe.Sizeof(winNotifyIconDataW{})]byte{}
	_ [48]byte  = [unsafe.Sizeof(winMsg{})]byte{}
	_ [152]byte = [unsafe.Sizeof(winOpenFileNameW{})]byte{}
)

var (
	kernel32DLL = windows.NewLazySystemDLL("kernel32.dll")
	user32DLL   = windows.NewLazySystemDLL("user32.dll")
	shell32DLL  = windows.NewLazySystemDLL("shell32.dll")

	procGetModuleHandleW = kernel32DLL.NewProc("GetModuleHandleW")
	procGlobalAlloc      = kernel32DLL.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32DLL.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32DLL.NewProc("GlobalUnlock")
	procGlobalFree              = kernel32DLL.NewProc("GlobalFree")
	procRtlMoveMemory           = kernel32DLL.NewProc("RtlMoveMemory")
	procGetCurrentProcess       = kernel32DLL.NewProc("GetCurrentProcess")
	procSetProcessWorkingSetSz  = kernel32DLL.NewProc("SetProcessWorkingSetSize")

	procRegisterClassExW       = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32DLL.NewProc("CreateWindowExW")
	procDestroyWindow          = user32DLL.NewProc("DestroyWindow")
	procDefWindowProcW         = user32DLL.NewProc("DefWindowProcW")
	procFindWindowW            = user32DLL.NewProc("FindWindowW")
	procPostMessageW           = user32DLL.NewProc("PostMessageW")
	procPostQuitMessage        = user32DLL.NewProc("PostQuitMessage")
	procGetMessageW            = user32DLL.NewProc("GetMessageW")
	procTranslateMessage       = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW       = user32DLL.NewProc("DispatchMessageW")
	procRegisterWindowMessageW = user32DLL.NewProc("RegisterWindowMessageW")
	procLoadImageW             = user32DLL.NewProc("LoadImageW")
	procLoadIconW              = user32DLL.NewProc("LoadIconW")
	procGetSystemMetrics       = user32DLL.NewProc("GetSystemMetrics")
	procShowWindowAsync        = user32DLL.NewProc("ShowWindowAsync")
	procIsIconic               = user32DLL.NewProc("IsIconic")
	procSetForegroundWindow    = user32DLL.NewProc("SetForegroundWindow")
	procGetCursorPos           = user32DLL.NewProc("GetCursorPos")
	procCreatePopupMenu        = user32DLL.NewProc("CreatePopupMenu")
	procAppendMenuW            = user32DLL.NewProc("AppendMenuW")
	procTrackPopupMenu         = user32DLL.NewProc("TrackPopupMenu")
	procDestroyMenu            = user32DLL.NewProc("DestroyMenu")
	procOpenClipboard          = user32DLL.NewProc("OpenClipboard")
	procEmptyClipboard         = user32DLL.NewProc("EmptyClipboard")
	procSetClipboardData       = user32DLL.NewProc("SetClipboardData")
	procCloseClipboard         = user32DLL.NewProc("CloseClipboard")

	procShellNotifyIconW = shell32DLL.NewProc("Shell_NotifyIconW")
)

type winTrayState struct {
	mu               sync.Mutex
	mutexHandle      windows.Handle
	mainHWND         uintptr
	trayHWND         uintptr
	trayIcon         uintptr
	lastTip          string
	wmTaskbarCreated uint32
	mgr              *AppManager
	showFn           func()
	shutdownFn       func()
	stopCh           chan struct{}
	started          bool
}

var winTray winTrayState

func registerDesktopIntegration(_ []byte) {}

func hasNativeTray() bool { return true }

func ensureSingleInstance() bool {
	namePtr, _ := windows.UTF16PtrFromString(trayMutexName)
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			cls, _ := windows.UTF16PtrFromString(trayClassName)
			hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
			if hwnd != 0 {
				_, _, _ = procPostMessageW.Call(hwnd, wmAppOpenUI, 0, 0)
			}
			return true
		}
		return false
	}
	winTray.mu.Lock()
	winTray.mutexHandle = h
	winTray.mu.Unlock()
	return false
}

func handleNativeViewEvent(ev app.ViewEvent) {
	ve, ok := ev.(app.Win32ViewEvent)
	if !ok {
		return
	}
	if !ve.Valid() {
		winTray.mu.Lock()
		winTray.mainHWND = 0
		winTray.mu.Unlock()
		return
	}
	winTray.mu.Lock()
	winTray.mainHWND = ve.HWND
	winTray.mu.Unlock()

	// Set our embedded Rill PE icon on the native Gio window asynchronously.
	// NEVER call SendMessageW here: Gio's Win32 UI thread is blocked inside
	// deliverEvent waiting for g.loop to finish handling Win32ViewEvent before
	// entering GetMessage, so a synchronous cross-thread SendMessageW deadlocks
	// both threads immediately on window startup.
	hInst, _, _ := procGetModuleHandleW.Call(0)
	hBig := loadEmbeddedIcon(hInst, false)
	hSmall := loadEmbeddedIcon(hInst, true)
	if hBig != 0 {
		_, _, _ = procPostMessageW.Call(ve.HWND, wmSetIcon, iconBig, hBig)
	}
	if hSmall != 0 {
		_, _, _ = procPostMessageW.Call(ve.HWND, wmSetIcon, iconSmall, hSmall)
	}
}

func hideNativeWindow() {
	winTray.mu.Lock()
	hwnd := winTray.mainHWND
	winTray.mu.Unlock()
	if hwnd != 0 {
		// MUST use ShowWindowAsync (never ShowWindow): called from *app.ClosingEvent
		// while Gio's Win32 UI thread is blocked inside WM_CLOSE waiting for g.loop.
		_, _, _ = procShowWindowAsync.Call(hwnd, swHide)
	}
}

func showNativeWindow() {
	winTray.mu.Lock()
	hwnd := winTray.mainHWND
	winTray.mu.Unlock()
	if hwnd == 0 {
		return
	}
	// Use ShowWindowAsync so trayWndProc never blocks cross-thread on mainHWND.
	_, _, _ = procShowWindowAsync.Call(hwnd, swShow)
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		_, _, _ = procShowWindowAsync.Call(hwnd, swRestore)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

func trimNativeProcessMemory() {
	h, _, _ := procGetCurrentProcess.Call()
	if h != 0 {
		neg1 := ^uintptr(0)
		_, _, _ = procSetProcessWorkingSetSz.Call(h, neg1, neg1)
	}
}

func startNativeTray(mgr *AppManager, onShow func(), onQuit func()) {
	winTray.mu.Lock()
	if winTray.started {
		winTray.mu.Unlock()
		return
	}
	winTray.started = true
	winTray.mgr = mgr
	winTray.showFn = onShow
	winTray.shutdownFn = onQuit
	winTray.stopCh = make(chan struct{})
	winTray.mu.Unlock()

	go runWindowsTrayLoop()
}

func notifyNativeTrayState(_ *AppManager) {
	winTray.mu.Lock()
	hwnd := winTray.trayHWND
	winTray.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmAppUpdateTip, 0, 0)
	}
}

func stopNativeTray() {
	winTray.mu.Lock()
	hwnd := winTray.trayHWND
	stopCh := winTray.stopCh
	winTray.stopCh = nil
	mh := winTray.mutexHandle
	winTray.mutexHandle = 0
	winTray.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
	if mh != 0 {
		_ = windows.CloseHandle(mh)
	}
}

func loadEmbeddedIcon(hInst uintptr, small bool) uintptr {
	var cx, cy uintptr
	flags := uintptr(lrShared)
	if small {
		cx, _, _ = procGetSystemMetrics.Call(smCxSmIcon)
		cy, _, _ = procGetSystemMetrics.Call(smCySmIcon)
	} else {
		flags |= lrDefaultSize
	}
	hIcon, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, cx, cy, flags)
	if hIcon != 0 {
		return hIcon
	}
	hIcon, _, _ = procLoadIconW.Call(hInst, 1)
	if hIcon != 0 {
		return hIcon
	}
	hIcon, _, _ = procLoadIconW.Call(0, idiApplication)
	return hIcon
}

func runWindowsTrayLoop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIconBig := loadEmbeddedIcon(hInst, false)
	hIconSmall := loadEmbeddedIcon(hInst, true)

	clsPtr, _ := windows.UTF16PtrFromString(trayClassName)
	titlePtr, _ := windows.UTF16PtrFromString("Rill")

	wc := winWndClassExW{
		cbSize:        uint32(unsafe.Sizeof(winWndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		hIcon:         hIconBig,
		hIconSm:       hIconSmall,
		lpszClassName: clsPtr,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	tbcStr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbcMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbcStr)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsOverlappedWin,
		cwUseDefault, cwUseDefault, 200, 120,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	winTray.mu.Lock()
	winTray.trayHWND = hwnd
	winTray.trayIcon = hIconSmall
	winTray.wmTaskbarCreated = uint32(tbcMsg)
	stopCh := winTray.stopCh
	winTray.mu.Unlock()

	addOrModifyTrayIcon(hwnd, hIconSmall, nimAdd, currentTrayTip())

	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
				_, _, _ = procPostMessageW.Call(hwnd, wmAppUpdateTip, 0, 0)
			}
		}
	}()

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func currentTrayTip() string {
	winTray.mu.Lock()
	mgr := winTray.mgr
	winTray.mu.Unlock()
	if mgr == nil {
		return "Rill"
	}
	st := mgr.BuildState()
	if st.Connected {
		if st.ActiveNode != "" {
			return fmt.Sprintf("Rill - 已连接 (%s)", st.ActiveNode)
		}
		return "Rill - 已连接"
	}
	return "Rill - 未连接"
}

func addOrModifyTrayIcon(hwnd, hIcon uintptr, action uint32, tip string) {
	var nid winNotifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmAppTrayEvent
	nid.hIcon = hIcon
	encoded := utf16.Encode([]rune(tip))
	if len(encoded) >= len(nid.szTip) {
		encoded = encoded[:len(nid.szTip)-1]
	}
	copy(nid.szTip[:], encoded)
	_, _, _ = procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
}

func deleteTrayIcon(hwnd uintptr) {
	var nid winNotifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func showTrayContextMenu(hwnd uintptr) {
	winTray.mu.Lock()
	mgr := winTray.mgr
	showFn := winTray.showFn
	shutdownFn := winTray.shutdownFn
	winTray.mu.Unlock()
	if mgr == nil {
		return
	}

	st := mgr.BuildState()
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(flags uintptr, id uintptr, label string) {
		var ptr uintptr
		if label != "" {
			u16, _ := windows.UTF16PtrFromString(label)
			ptr = uintptr(unsafe.Pointer(u16))
		}
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, ptr)
	}

	statusLabel := "未连接"
	if st.Connected {
		statusLabel = fmt.Sprintf("已连接: %s (%s)", st.ActiveNode, st.ActiveListen)
	}
	appendItem(mfString|mfDisabled|mfGrayed, 0, statusLabel)
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, menuOpenUI, "打开主界面")

	if st.Connected {
		appendItem(mfString, menuToggleConn, "断开连接")
	} else {
		appendItem(mfString, menuToggleConn, "连接")
	}

	proxyFlags := uintptr(mfString)
	if st.SysProxyOn {
		proxyFlags |= mfChecked
	} else if !st.Connected {
		proxyFlags |= mfDisabled | mfGrayed
	}
	appendItem(proxyFlags, menuToggleProxy, "系统代理")

	addr := st.ActiveListen
	if addr == "" {
		addr = st.Settings.Listen
	}
	if addr == "" {
		addr = "127.0.0.1:18780"
	}
	appendItem(mfString, menuCopyAddr, fmt.Sprintf("复制代理地址 (%s)", addr))
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, menuQuit, "退出 Rill")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	cmdID, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmReturnCmd|tpmNonotify,
		uintptr(pt.X), uintptr(pt.Y),
		0, hwnd, 0,
	)
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch cmdID {
	case menuOpenUI:
		if showFn != nil {
			showFn()
		}
	case menuToggleConn:
		go func() {
			if st.Connected {
				mgr.Disconnect()
			} else {
				_ = mgr.Connect(st.ActiveNode, st.Settings.Mode)
			}
			_, _, _ = procPostMessageW.Call(hwnd, wmAppUpdateTip, 0, 0)
		}()
	case menuToggleProxy:
		go func() {
			_ = mgr.SetSystemProxy(!st.SysProxyOn)
			_, _, _ = procPostMessageW.Call(hwnd, wmAppUpdateTip, 0, 0)
		}()
	case menuCopyAddr:
		setWindowsClipboard(hwnd, addr)
	case menuQuit:
		deleteTrayIcon(hwnd)
		if shutdownFn != nil {
			go shutdownFn()
		}
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

func setWindowsClipboard(hwnd uintptr, text string) {
	u16 := utf16.Encode([]rune(text + "\x00"))
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), byteLen)
	_, _, _ = procGlobalUnlock.Call(hMem)

	ok, _, _ := procOpenClipboard.Call(hwnd)
	if ok == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return
	}
	_, _, _ = procEmptyClipboard.Call()
	res, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem)
	_, _, _ = procCloseClipboard.Call()
	if res == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
	}
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	winTray.mu.Lock()
	tbc := winTray.wmTaskbarCreated
	hIcon := winTray.trayIcon
	showFn := winTray.showFn
	shutdownFn := winTray.shutdownFn
	winTray.mu.Unlock()

	if tbc != 0 && msg == tbc {
		tip := currentTrayTip()
		winTray.mu.Lock()
		winTray.lastTip = tip
		winTray.mu.Unlock()
		addOrModifyTrayIcon(hwnd, hIcon, nimAdd, tip)
		return 0
	}

	switch msg {
	case wmAppTrayEvent:
		ev := uint32(lParam & 0xFFFF)
		switch ev {
		case wmLButtonUp, wmLButtonDblClk:
			if showFn != nil {
				showFn()
			}
		case wmRButtonUp, wmContextMenu:
			showTrayContextMenu(hwnd)
		}
		return 0

	case wmAppOpenUI:
		if showFn != nil {
			showFn()
		}
		return 0

	case wmAppUpdateTip:
		tip := currentTrayTip()
		winTray.mu.Lock()
		changed := tip != winTray.lastTip
		if changed {
			winTray.lastTip = tip
		}
		winTray.mu.Unlock()
		if changed {
			addOrModifyTrayIcon(hwnd, hIcon, nimModify, tip)
		}
		return 0

	case wmQueryEndSess:
		return 1

	case wmEndSession:
		if wParam != 0 {
			deleteTrayIcon(hwnd)
			if shutdownFn != nil {
				shutdownFn()
			}
		}
		return 0

	case wmClose:
		deleteTrayIcon(hwnd)
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		deleteTrayIcon(hwnd)
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}
