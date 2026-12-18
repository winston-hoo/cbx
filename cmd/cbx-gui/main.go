// Command cbx-gui runs the CBX desktop GUI.
//
// The window is rendered by the system's WebView2 runtime (go-webview2) and
// the whole front end is embedded in the executable, so the app ships as a
// single self-contained .exe. All cryptography runs in-process through
// internal/desktop (which wraps the same vault packages as the cbx CLI).
//
// When WebView2 cannot create a controller (for example in a restricted
// session whose WebView2 browser process is blocked), the same embedded page
// is opened in a system Edge/Chrome --app window backed by a loopback-only
// HTTP bridge to the same Go bindings.
package main

import (
	_ "embed"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	webview2 "github.com/jchv/go-webview2"

	"cbx/internal/cli"
	"cbx/internal/desktop"
)

//go:embed web/index.html
var indexHTML []byte

// binder exposes the backend to JavaScript. Each method becomes a global JS
// function of the same name returning a Promise; a non-nil error rejects the
// Promise with the error text.
type binder struct {
	m *desktop.Manager
}

func (b *binder) info() desktop.AppInfo { return b.m.AppInfo() }

func (b *binder) describe(mode, path string) (*desktop.PickedInput, error) {
	return desktop.DescribeInput(mode, path)
}

func (b *binder) encryptStart(p desktop.EncryptParams) (desktop.SubmitResult, error) {
	return b.m.StartEncrypt(p)
}

func (b *binder) decryptStart(p desktop.DecryptParams) (desktop.SubmitResult, error) {
	return b.m.StartDecrypt(p)
}

func (b *binder) verifyStart(p desktop.VerifyParams) (desktop.SubmitResult, error) {
	return b.m.StartVerify(p)
}

func (b *binder) inspectStart(p desktop.InspectParams) (desktop.SubmitResult, error) {
	return b.m.StartInspect(p)
}

func (b *binder) snapshot(id string) (desktop.Snapshot, error) { return b.m.Snapshot(id) }

func (b *binder) cancel(id string) error { return b.m.Cancel(id) }

func (b *binder) pickFile(kind, title, startDir string) (string, error) {
	return desktop.PickFile(kind, title, startDir)
}

func (b *binder) pickSave(title, startDir, defaultName, ext string) (string, error) {
	return desktop.PickSaveFile(title, startDir, defaultName, ext)
}

func (b *binder) pickDir(title, startDir string) (string, error) {
	return desktop.PickDirectory(title, startDir)
}

func (b *binder) copy(text string) error { return desktop.ClipboardSetText(text) }

func (b *binder) open(path string) error { return desktop.OpenPath(path) }

func (b *binder) reveal(path string) error { return desktop.RevealPath(path) }

func (b *binder) saveText(path, text string) error { return desktop.SaveTextFile(path, text) }

type binding struct {
	name string
	fn   any
}

func bindingsFor(b *binder) []binding {
	return []binding{
		{"cbxInfo", b.info},
		{"cbxDescribe", b.describe},
		{"cbxEncryptStart", b.encryptStart},
		{"cbxDecryptStart", b.decryptStart},
		{"cbxVerifyStart", b.verifyStart},
		{"cbxInspectStart", b.inspectStart},
		{"cbxSnapshot", b.snapshot},
		{"cbxCancel", b.cancel},
		{"cbxPickFile", b.pickFile},
		{"cbxPickSave", b.pickSave},
		{"cbxPickDir", b.pickDir},
		{"cbxCopy", b.copy},
		{"cbxOpen", b.open},
		{"cbxReveal", b.reveal},
		{"cbxSaveText", b.saveText},
	}
}

func main() {
	// WebView2 must be created and pumped on a single, locked OS thread.
	runtime.LockOSThread()

	// Crisp rendering on high-DPI displays. Must happen before any window.
	desktop.EnableDPIAwareness()

	b := &binder{m: desktop.NewManager()}
	bindings := bindingsFor(b)

	w, webviewErr := tryWebView(candidateProfileDirs())
	if w != nil {
		_ = os.Remove("cbx-gui-error.log")
		defer w.Destroy()
		for _, bd := range bindings {
			if err := w.Bind(bd.name, bd.fn); err != nil {
				log.Fatalf("bind %s: %v", bd.name, err)
			}
		}
		w.SetHtml(string(indexHTML))
		w.Run()
		return
	}

	// WebView2 failed. Try the system Edge/Chrome in app mode first.
	if err := runBrowserFallback(bindings); err == nil {
		_ = os.Remove("cbx-gui-error.log")
		return
	} else {
		// Write diagnostics next to the executable so a failure can be
		// investigated without relying on the message box.
		msg := fmt.Sprintf("WebView2: %s\n浏览器回退: %v\n", webviewErr, err)
		if werr := os.WriteFile("cbx-gui-error.log", []byte(msg), 0o644); werr != nil {
			log.Printf("write error log: %v", werr)
		}
		desktop.ShowError("CBX 加密工具",
			"无法初始化窗口界面。\n\n本程序需要系统自带的 Microsoft Edge WebView2 运行时，或已安装的 Microsoft Edge / Google Chrome。\n"+
				"请确认已安装 WebView2（Windows 11 通常已内置），或改用命令行版 cbx.exe。\n\n"+
				"错误详情："+webviewErr)
		os.Exit(1)
	}
}

// tryWebView tries to initialize the WebView2 runtime in each candidate data
// directory, returning the first window that could be created together with the
// last initialization error.
func tryWebView(dirs []string) (webview2.WebView, string) {
	if len(dirs) == 0 {
		return nil, "没有可用的用户数据目录"
	}
	lastErr := ""
	for _, dataPath := range dirs {
		w := webview2.NewWithOptions(webview2.WebViewOptions{
			Debug:     false,
			DataPath:  dataPath,
			AutoFocus: true,
			WindowOptions: webview2.WindowOptions{
				Title:  "CBX 加密工具 " + cli.AppVersion,
				Width:  1120,
				Height: 800,
				Center: true,
			},
		})
		if w != nil {
			return w, ""
		}
		lastErr = webview2.LastInitError()
		if lastErr == "" {
			lastErr = "未知原因（" + dataPath + "）"
		}
	}
	return nil, lastErr
}

// runBrowserFallback serves the embedded UI through a loopback bridge and
// opens it with the first available Chromium browser in --app mode.
func runBrowserFallback(bindings []binding) error {
	m := make(map[string]any, len(bindings))
	for _, bd := range bindings {
		m[bd.name] = bd.fn
	}
	bridge, err := startBridge(indexHTML, m)
	if err != nil {
		return fmt.Errorf("启动本地服务失败：%w", err)
	}
	defer bridge.shutdown()

	exe, name, err := findBrowser()
	if err != nil {
		return err
	}
	userDir := firstUsableDir(browserProfileDirs())
	if userDir == "" {
		return errors.New("无法创建浏览器用户数据目录")
	}
	args := []string{
		"--app=" + bridge.baseURL,
		"--user-data-dir=" + userDir,
		"--window-size=1120,800",
		"--no-first-run",
		"--no-default-browser-check",
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动 %s 失败：%w", name, err)
	}
	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return err
		}
		// The browser exited with a non-zero code (for example when the window
		// was closed); the bridge served the app, so this is not fatal.
	}
	return nil
}

func findBrowser() (string, string, error) {
	var candidates []string
	if ed := os.Getenv("ProgramFiles(x86)"); ed != "" {
		candidates = append(candidates, filepath.Join(ed, "Microsoft", "Edge", "Application", "msedge.exe"))
	}
	if ed := os.Getenv("ProgramFiles"); ed != "" {
		candidates = append(candidates, filepath.Join(ed, "Microsoft", "Edge", "Application", "msedge.exe"))
	}
	if ed := os.Getenv("LocalAppData"); ed != "" {
		candidates = append(candidates, filepath.Join(ed, "Microsoft", "Edge", "Application", "msedge.exe"))
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		candidates = append(candidates, filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"))
	}
	if pf := os.Getenv("ProgramFiles(x86)"); pf != "" {
		candidates = append(candidates, filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"))
	}
	if la := os.Getenv("LocalAppData"); la != "" {
		candidates = append(candidates, filepath.Join(la, "Google", "Chrome", "Application", "chrome.exe"))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, filepath.Base(c), nil
		}
	}
	return "", "", errors.New("未找到可用的 Microsoft Edge 或 Google Chrome")
}

// firstUsableDir returns the first directory that can be created, or "".
func firstUsableDir(dirs []string) string {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	return ""
}

// candidateProfileDirs returns, in order of preference, the directories that
// may host the WebView2 user data folder.
func candidateProfileDirs() []string {
	return profileDirs("webview2")
}

// browserProfileDirs returns directories for the Edge/Chrome --app fallback
// profile, kept separate from the user's normal browser profile.
func browserProfileDirs() []string {
	return profileDirs("browser")
}

// profileDirs lists candidate data directories. A directory next to the
// executable (same volume) is tried first: some locked-down Windows sessions
// block the WebView2 browser process from writing under the roaming AppData
// tree, while a folder on the application's own volume works. The per-user
// AppData and temp locations remain as fallbacks for read-only install
// folders and for machines where the executable sits on a volume that disallows
// browser profile files (for example a network share).
func profileDirs(leaf string) []string {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		dirs = append(dirs, filepath.Join(filepath.Dir(exe), "cbx-gui-data", leaf))
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		dirs = append(dirs, filepath.Join(dir, "cbx-gui", leaf))
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		dirs = append(dirs, filepath.Join(dir, "cbx-gui", leaf))
	}
	if dir := os.TempDir(); dir != "" {
		dirs = append(dirs, filepath.Join(dir, "cbx-gui", leaf))
	}
	seen := make(map[string]bool, len(dirs))
	clean := make([]string, 0, len(dirs))
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		clean = append(clean, d)
	}
	return clean
}
