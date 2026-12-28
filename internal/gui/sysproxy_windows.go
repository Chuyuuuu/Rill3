//go:build windows

package gui

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	winInetSettingsPath  = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	winInetSettingsChg   = 39 // INTERNET_OPTION_SETTINGS_CHANGED
	winInetRefresh       = 37 // INTERNET_OPTION_REFRESH
	winDefaultBypassList = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>"
)

var (
	sysProxyMu    sync.Mutex
	wininetDLL    = syscall.NewLazyDLL("wininet.dll")
	procInetSetOp = wininetDLL.NewProc("InternetSetOptionW")
)

func notifyWinInet() {
	_, _, _ = procInetSetOp.Call(0, winInetSettingsChg, 0, 0)
	_, _, _ = procInetSetOp.Call(0, winInetRefresh, 0, 0)
}

func enableSystemProxy(host string, port int) error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	k, err := registry.OpenKey(registry.CURRENT_USER, winInetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings registry: %w", err)
	}
	defer k.Close()

	server := fmt.Sprintf("%s:%d", host, port)
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", server); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", winDefaultBypassList); err != nil {
		return err
	}
	notifyWinInet()
	return nil
}

func disableSystemProxy() error {
	sysProxyMu.Lock()
	defer sysProxyMu.Unlock()

	k, err := registry.OpenKey(registry.CURRENT_USER, winInetSettingsPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return err
	}
	notifyWinInet()
	return nil
}

func systemProxyPlatformNote() string {
	return "Windows WinINET Registry (HTTP + HTTPS)"
}

var (
	winShell32DLL     = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = winShell32DLL.NewProc("ShellExecuteW")
)

func openSystemURL(rawURL string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return err
	}
	const swShowNormal = 1
	r, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0, 0, swShowNormal,
	)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW failed (code %d): %v", r, callErr)
	}
	return nil
}

type winOpenFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        unsafe.Pointer
	dwReserved        uint32
	flagsEx           uint32
}

var (
	comdlg32DLL         = windows.NewLazySystemDLL("comdlg32.dll")
	procGetOpenFileName = comdlg32DLL.NewProc("GetOpenFileNameW")
	procCommDlgExtErr   = comdlg32DLL.NewProc("CommDlgExtendedError")
)

func pickConfigFile(initialDir string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const (
		ofnNoChangeDir   = 0x00000008
		ofnPathMustExist = 0x00000800
		ofnFileMustExist = 0x00001000
		ofnExplorer      = 0x00080000
	)

	fileBuf := make([]uint16, 4096)
	filter := utf16.Encode([]rune("JSON 配置文件 (*.json)\x00*.json\x00所有文件 (*.*)\x00*.*\x00\x00"))
	title, _ := windows.UTF16PtrFromString("选择 Rill JSON 配置文件")
	defExt, _ := windows.UTF16PtrFromString("json")

	var initDirPtr *uint16
	if initialDir != "" {
		if st, err := os.Stat(initialDir); err == nil && st.IsDir() {
			initDirPtr, _ = windows.UTF16PtrFromString(initialDir)
		}
	}

	var ofn winOpenFileNameW
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))
	ofn.lpstrFilter = &filter[0]
	ofn.nFilterIndex = 1
	ofn.lpstrFile = &fileBuf[0]
	ofn.nMaxFile = uint32(len(fileBuf))
	ofn.lpstrInitialDir = initDirPtr
	ofn.lpstrTitle = title
	ofn.lpstrDefExt = defExt
	ofn.flags = ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir | ofnExplorer

	ret, _, _ := procGetOpenFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		extErr, _, _ := procCommDlgExtErr.Call()
		if extErr == 0 {
			return "", nil
		}
		return "", fmt.Errorf("Windows 文件选择器错误 (0x%x)", extErr)
	}
	return windows.UTF16ToString(fileBuf), nil
}
