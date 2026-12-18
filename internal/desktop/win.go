//go:build windows

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/sqweek/dialog"
	"golang.org/x/sys/windows"

	"github.com/TheTitanrain/w32"
)

// File filter descriptions shown in the native dialogs.
const (
	filterAllFiles = "所有文件 (*.*)|*.*"
	filterCBX      = "CBX 加密文件 (*.cbx;*.cbx2)|*.cbx;*.cbx2"
	filterPlain    = "所有文件 (*.*)|*.*"
)

// errUserCancelled is returned by the picker bindings when the user closes a
// dialog without choosing anything. The front end treats it as a no-op.
var errUserCancelled = errors.New("user cancelled")

// PickFile shows a native open-file dialog and returns the selected absolute
// path, or "" when the user cancels. kind selects the file filter:
// "encrypt" (any file), "encrypted" (CBX containers), "recovery" (recovery
// records / key files) or "any".
func PickFile(kind, title, startDir string) (string, error) {
	desc, exts := filterFor(kind)
	b := dialog.File().Title(title)
	if startDir != "" {
		if st, err := os.Stat(startDir); err == nil && st.IsDir() {
			b.SetStartDir(startDir)
		}
	}
	b.Filter(desc, exts...)
	b.Filter("所有文件", "*")
	path, err := b.Load()
	if err != nil {
		if errors.Is(err, dialog.ErrCancelled) {
			return "", nil
		}
		return "", err
	}
	return path, nil
}

// PickSaveFile shows a native save-file dialog pre-filled with defaultName in
// startDir. Returns "" when the user cancels.
func PickSaveFile(title, startDir, defaultName, ext string) (string, error) {
	b := dialog.File().Title(title)
	if startDir != "" {
		if st, err := os.Stat(startDir); err == nil && st.IsDir() {
			b.SetStartDir(startDir)
		}
	}
	if defaultName != "" {
		b.SetStartFile(defaultName)
	}
	if ext != "" {
		b.Filter(strings.ToUpper(strings.TrimPrefix(ext, "."))+" 文件", ext)
	}
	b.Filter("所有文件", "*")
	path, err := b.Save()
	if err != nil {
		if errors.Is(err, dialog.ErrCancelled) {
			return "", nil
		}
		return "", err
	}
	if ext != "" && filepath.Ext(path) == "" {
		path += ext
	}
	return path, nil
}

// PickDirectory shows a folder picker. Returns "" when the user cancels.
func PickDirectory(title, startDir string) (string, error) {
	b := dialog.Directory().Title(title)
	if startDir != "" {
		if st, err := os.Stat(startDir); err == nil && st.IsDir() {
			b.SetStartDir(startDir)
		}
	}
	dir, err := b.Browse()
	if err != nil {
		if errors.Is(err, dialog.ErrCancelled) {
			return "", nil
		}
		return "", err
	}
	return dir, nil
}

func filterFor(kind string) (string, []string) {
	switch kind {
	case "encrypted":
		return "CBX 加密文件", []string{"cbx", "cbx2"}
	case "recovery":
		return "恢复记录与密钥", []string{"json", "txt"}
	case "encrypt":
		return "所有文件", []string{"*"}
	default:
		return "所有文件", []string{"*"}
	}
}

// SaveTextFile writes UTF-8 text to path, replacing any existing file. Used
// for exporting a recovery key the user asked to save.
func SaveTextFile(path, text string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("路径为空")
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return errors.New("无法写入文件：" + err.Error())
	}
	return nil
}

// ClipboardSetText copies text to the system clipboard as CF_UNICODETEXT.
func ClipboardSetText(text string) error {
	u16, err := windows.UTF16FromString(text)
	if err != nil {
		return errors.New("文本包含无法复制的字符")
	}
	size := len(u16) * 2
	h, err := globalAlloc(w32.GMEM_MOVEABLE, uint32(size))
	if err != nil {
		return err
	}
	ptr, err := globalLock(h)
	if err != nil {
		globalFree(h)
		return err
	}
	dst := unsafe.Slice((*byte)(ptr), size)
	src := unsafe.Slice((*byte)(unsafe.Pointer(&u16[0])), size)
	copy(dst, src)
	globalUnlock(h)

	if !w32.OpenClipboard(0) {
		globalFree(h)
		return errors.New("无法打开剪贴板")
	}
	defer w32.CloseClipboard()
	if !w32.EmptyClipboard() {
		globalFree(h)
		return errors.New("无法清空剪贴板")
	}
	if w32.SetClipboardData(w32.CF_UNICODETEXT, w32.HANDLE(h)) == 0 {
		globalFree(h)
		return errors.New("无法写入剪贴板")
	}
	// Ownership of h has been transferred to the clipboard on success.
	return nil
}

var (
	modUser32Dia      = windows.NewLazySystemDLL("user32.dll")
	procSetDPIAware   = modUser32Dia.NewProc("SetProcessDPIAware")
	procSetDPIContext = modUser32Dia.NewProc("SetProcessDpiAwarenessContext")
)

// globalAlloc / globalLock wrap the w32 helpers (which panic on failure) so
// the clipboard code can report a normal error instead.
func globalAlloc(flags uint, size uint32) (h uintptr, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("内存分配失败")
		}
	}()
	return uintptr(w32.GlobalAlloc(flags, size)), nil
}

func globalLock(h uintptr) (p unsafe.Pointer, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("无法锁定剪贴板内存")
		}
	}()
	return w32.GlobalLock(w32.HGLOBAL(h)), nil
}

func safeCall(fn func()) {
	defer func() { _ = recover() }()
	fn()
}

func globalUnlock(h uintptr) { safeCall(func() { w32.GlobalUnlock(w32.HGLOBAL(h)) }) }

func globalFree(h uintptr) { safeCall(func() { w32.GlobalFree(w32.HGLOBAL(h)) }) }

// EnableDPIAwareness opts the process into Per-Monitor-V2 DPI awareness so the
// WebView2 content is crisp on high-DPI displays. It falls back to the older
// APIs on Windows versions that lack the newer ones. Call before creating any
// window.
func EnableDPIAwareness() {
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
	r, _, _ := procSetDPIContext.Call(uintptr(^uintptr(3)))
	if r != 0 {
		return
	}
	// SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE=2) lives in shcore.
	modShcore := windows.NewLazySystemDLL("shcore.dll")
	if proc := modShcore.NewProc("SetProcessDpiAwareness"); proc.Find() == nil {
		if r, _, _ := proc.Call(2); r == 0 {
			return
		}
	}
	_, _, _ = procSetDPIAware.Call()
}

// OpenPath opens a file with its associated program, or a directory in the
// shell, via ShellExecuteW.
func OpenPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("路径为空")
	}
	if _, err := os.Stat(path); err != nil {
		return errors.New("文件不存在或已被移动")
	}
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("open")
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return errors.New("无法打开：" + err.Error())
	}
	return nil
}

// RevealPath opens the containing folder in Explorer and selects the item
// when it exists.
func RevealPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("路径为空")
	}
	path = filepath.Clean(path)
	if _, err := os.Stat(path); err == nil {
		exe, _ := windows.UTF16PtrFromString("explorer.exe")
		arg, _ := windows.UTF16PtrFromString(`/select,"` + path + `"`)
		verb, _ := windows.UTF16PtrFromString("open")
		if err := windows.ShellExecute(0, verb, exe, arg, nil, windows.SW_SHOWNORMAL); err != nil {
			return errors.New("无法打开所在文件夹：" + err.Error())
		}
		return nil
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); err != nil {
		return errors.New("文件夹不存在")
	}
	return OpenPath(dir)
}

// ShowError displays a native error box. Used only when the WebView fails to
// initialize.
func ShowError(title, message string) {
	text, _ := syscall.UTF16PtrFromString(message)
	cap, _ := syscall.UTF16PtrFromString(title)
	_, _, _ = modUser32Dia.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(cap)), w32.MB_OK|w32.MB_ICONERROR)
}
