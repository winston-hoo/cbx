// Package desktop implements the CBX desktop GUI backend.
//
// ops.go contains the UI-independent operations (encrypt, decrypt, verify,
// inspect) and the asynchronous task manager. win.go binds these to the
// WebView2 window; ops.go has no platform-specific dependencies so it can be
// covered by ordinary Go tests.
package desktop

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	cbx1format "cbx/internal/cbx1/format"
	cbx1vault "cbx/internal/cbx1/vault"
	cbx2format "cbx/internal/cbx2/format"
	"cbx/internal/cbx2/recovery"
	cbx2vault "cbx/internal/cbx2/vault"
	"cbx/internal/cli"
	"cbx/internal/fileio"
)

// ---------------------------------------------------------------------------
// Parameters and results (JSON tags match what the front end sends/receives).
// ---------------------------------------------------------------------------

// EncryptParams configures a CBX2 encryption task.
type EncryptParams struct {
	Input        string `json:"input"`
	Output       string `json:"output"`
	Password     string `json:"password"`
	KDF          string `json:"kdf"`
	ChunkSize    string `json:"chunkSize"`
	Recovery     bool   `json:"recovery"`
	RecoveryDir  string `json:"recoveryDir"`
	RemoveSource bool   `json:"removeSource"`
	Force        bool   `json:"force"`
}

// DecryptParams configures a decryption task.
type DecryptParams struct {
	Input        string `json:"input"`
	Output       string `json:"output"`
	Mode         string `json:"mode"` // password | recoveryFile | recoveryKey
	Password     string `json:"password"`
	RecoveryFile string `json:"recoveryFile"`
	RecoveryKey  string `json:"recoveryKey"`
	AutoFallback bool   `json:"autoFallback"`
	RemoveSource bool   `json:"removeSource"`
	Force        bool   `json:"force"`
}

// VerifyParams configures an integrity verification task.
type VerifyParams struct {
	Input        string `json:"input"`
	Mode         string `json:"mode"`
	Password     string `json:"password"`
	RecoveryFile string `json:"recoveryFile"`
	RecoveryKey  string `json:"recoveryKey"`
	AutoFallback bool   `json:"autoFallback"`
}

// InspectParams configures an inspect task. Password is optional.
type InspectParams struct {
	Input    string `json:"input"`
	Password string `json:"password"`
}

// SubmitResult is returned synchronously when a task is submitted. When
// NeedOverwrite is true no task was started and the caller must confirm with
// the user and resubmit with Force set.
type SubmitResult struct {
	TaskID        string `json:"taskId,omitempty"`
	NeedOverwrite bool   `json:"needOverwrite,omitempty"`
	Output        string `json:"output,omitempty"`
}

// EncryptResult is the result of a completed encryption.
type EncryptResult struct {
	Output       string `json:"output"`
	FileSize     int64  `json:"fileSize"`
	PlainSize    int64  `json:"plainSize"`
	Format       string `json:"format"`
	KDF          string `json:"kdf"`
	ChunkSize    uint32 `json:"chunkSize"`
	FileID       string `json:"fileId"`
	Recovery     bool   `json:"recovery"`
	RecoveryKey  string `json:"recoveryKey,omitempty"`
	RecoveryFile string `json:"recoveryFile,omitempty"`
	RecoveryDir  string `json:"recoveryDir,omitempty"`
	Removed      bool   `json:"removed"`
	Warning      string `json:"warning,omitempty"`
}

// DecryptResult is the result of a completed decryption.
type DecryptResult struct {
	Output       string `json:"output"`
	OriginalName string `json:"originalName"`
	Size         int64  `json:"size"`
	Format       string `json:"format"`
	UnlockedWith string `json:"unlockedWith"`
	Removed      bool   `json:"removed"`
	Warning      string `json:"warning,omitempty"`
}

// VerifyResult is the result of a completed verification.
type VerifyResult struct {
	Format       string `json:"format"`
	OriginalName string `json:"originalName"`
	Size         int64  `json:"size"`
	Chunks       uint64 `json:"chunks,omitempty"`
	UnlockedWith string `json:"unlockedWith"`
}

// MetaInfo is the encrypted metadata shown by inspect.
type MetaInfo struct {
	Name  string `json:"name"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime,omitempty"`
}

// InspectResult describes the public header (and optionally the encrypted
// metadata) of a CBX1 or CBX2 container.
type InspectResult struct {
	Format       string    `json:"format"`
	Version      int       `json:"version"`
	KDF          string    `json:"kdf"`
	AEAD         string    `json:"aead"`
	Profile      string    `json:"profile"`
	ArgonTime    uint32    `json:"argonTime"`
	ArgonMemKiB  uint32    `json:"argonMemKiB"`
	ArgonPar     uint8     `json:"argonPar"`
	ChunkSize    uint32    `json:"chunkSize"`
	MetaLen      uint32    `json:"metaLen"`
	FileID       string    `json:"fileId,omitempty"`
	PlainSize    *int64    `json:"plainSize,omitempty"`
	FileSize     int64     `json:"fileSize"`
	Chunks       uint64    `json:"chunks"`
	Slots        int       `json:"slots,omitempty"`
	SlotTypes    []string  `json:"slotTypes,omitempty"`
	RecoverySlot bool      `json:"recoverySlot,omitempty"`
	Meta         *MetaInfo `json:"meta,omitempty"`
}

// PickedInput describes a file chosen in a dialog or typed by the user.
type PickedInput struct {
	Path          string `json:"path"`
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	Format        string `json:"format"` // CBX2 | CBX1 | ""
	DefaultOutput string `json:"defaultOutput"`
}

// AppInfo is static information shown in the UI.
type AppInfo struct {
	Version            string `json:"version"`
	DefaultRecoveryDir string `json:"defaultRecoveryDir"`
}

// Snapshot is the polled state of an asynchronous task.
type Snapshot struct {
	ID        string `json:"id"`
	Op        string `json:"op"`
	Status    string `json:"status"` // running | done | error | cancelled
	Phase     string `json:"phase"`
	Done      int64  `json:"done"`
	Total     int64  `json:"total"`
	Error     string `json:"error,omitempty"`
	Result    any    `json:"result,omitempty"`
	ElapsedMs int64  `json:"elapsedMs"`
}

// ---------------------------------------------------------------------------
// Task manager.
// ---------------------------------------------------------------------------

// Task tracks one running operation. All fields are guarded by mu.
type Task struct {
	mu         sync.Mutex
	id         string
	op         string
	status     string
	phase      string
	done       int64
	total      int64
	errMsg     string
	result     any
	startedAt  time.Time
	finishedAt time.Time
	cancel     context.CancelFunc
}

func (t *Task) setPhase(phase string) {
	t.mu.Lock()
	if t.status == "running" {
		t.phase = phase
	}
	t.mu.Unlock()
}

func (t *Task) progress(done, total int64, phase string) {
	t.mu.Lock()
	if t.status == "running" {
		t.done = done
		t.total = total
		if phase != "" {
			t.phase = phase
		}
	}
	t.mu.Unlock()
}

func (t *Task) finish(res any, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.finishedAt = time.Now()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			t.status = "cancelled"
		} else {
			t.status = "error"
			t.errMsg = friendlyErrorText(err)
		}
		return
	}
	t.status = "done"
	t.result = res
	t.phase = "完成"
	if t.total > 0 {
		t.done = t.total
	}
}

// Manager owns all tasks created by the GUI.
type Manager struct {
	mu    sync.Mutex
	tasks map[string]*Task
	seq   uint64
}

// NewManager returns an empty Manager.
func NewManager() *Manager {
	return &Manager{tasks: make(map[string]*Task)}
}

func (m *Manager) start(op string, fn func(ctx context.Context, t *Task) (any, error)) string {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Task{
		status:    "running",
		phase:     "准备中…",
		startedAt: time.Now(),
		cancel:    cancel,
	}
	m.mu.Lock()
	m.seq++
	t.id = fmt.Sprintf("t%d", m.seq)
	t.op = op
	m.tasks[t.id] = t
	m.pruneLocked()
	m.mu.Unlock()

	go func() {
		res, err := fn(ctx, t)
		t.finish(res, err)
		cancel()
	}()
	return t.id
}

func (m *Manager) pruneLocked() {
	if len(m.tasks) <= 64 {
		return
	}
	for id, t := range m.tasks {
		if len(m.tasks) <= 32 {
			return
		}
		t.mu.Lock()
		done := t.status != "running"
		t.mu.Unlock()
		if done {
			delete(m.tasks, id)
		}
	}
}

// Snapshot returns the current state of a task.
func (m *Manager) Snapshot(id string) (Snapshot, error) {
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t == nil {
		return Snapshot{}, errors.New("任务不存在或已过期")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	elapsed := time.Since(t.startedAt)
	if t.status != "running" && !t.finishedAt.IsZero() {
		elapsed = t.finishedAt.Sub(t.startedAt)
	}
	return Snapshot{
		ID:        t.id,
		Op:        t.op,
		Status:    t.status,
		Phase:     t.phase,
		Done:      t.done,
		Total:     t.total,
		Error:     t.errMsg,
		Result:    t.result,
		ElapsedMs: elapsed.Milliseconds(),
	}, nil
}

// Cancel requests cancellation of a running task. The task stops at the next
// safe boundary and never commits a partial output file.
func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t == nil {
		return errors.New("任务不存在或已过期")
	}
	t.mu.Lock()
	running := t.status == "running"
	t.mu.Unlock()
	if !running {
		return nil
	}
	t.cancel()
	return nil
}

// AppInfo returns version and default recovery directory information.
func (m *Manager) AppInfo() AppInfo {
	dir, _ := recovery.DefaultDir()
	return AppInfo{Version: cli.AppVersion, DefaultRecoveryDir: dir}
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	if err != nil {
		return n, err
	}
	if cerr := c.ctx.Err(); cerr != nil {
		return n, cerr
	}
	return n, nil
}

type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c *ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

type ctxWriteSeeker struct {
	ctx context.Context
	ws  io.WriteSeeker
}

func (c *ctxWriteSeeker) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.ws.Write(p)
}

func (c *ctxWriteSeeker) Seek(offset int64, whence int) (int64, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.ws.Seek(offset, whence)
}

// friendlyErrorText maps vault errors to user-facing Chinese messages.
func friendlyErrorText(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "已取消"
	case errors.Is(err, cbx2vault.ErrAuth), errors.Is(err, cbx1vault.ErrAuth):
		return "密码或恢复密钥不正确，或文件已损坏、被截断或被篡改。"
	case errors.Is(err, cbx2format.ErrFormat), errors.Is(err, cbx1format.ErrFormat):
		return "文件格式无效或已损坏：" + err.Error()
	default:
		return err.Error()
	}
}

func detectFormat(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var magic [4]byte
	if n, _ := io.ReadFull(f, magic[:]); n != 4 {
		return ""
	}
	switch string(magic[:]) {
	case "CBX2":
		return "CBX2"
	case "CBX1":
		return "CBX1"
	}
	return ""
}

func defaultDecryptOutput(input string) string {
	ext := filepath.Ext(input)
	if strings.EqualFold(ext, ".cbx") || strings.EqualFold(ext, ".cbx2") {
		base := input[:len(input)-len(ext)]
		if base != "" && base != "." && base != "/" && base != "\\" {
			return base
		}
	}
	return input + ".dec"
}

func parseChunkSize(s string) (uint32, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return cbx2format.DefaultChunkSz, nil
	}
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "KIB"), strings.HasSuffix(s, "KB"), strings.HasSuffix(s, "K"):
		mult = 1 << 10
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "KIB"), "KB"), "K")
	case strings.HasSuffix(s, "MIB"), strings.HasSuffix(s, "MB"), strings.HasSuffix(s, "M"):
		mult = 1 << 20
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "MIB"), "MB"), "M")
	case strings.HasSuffix(s, "GIB"), strings.HasSuffix(s, "GB"), strings.HasSuffix(s, "G"):
		mult = 1 << 30
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "GIB"), "GB"), "G")
	}
	n, err := parseUint(s)
	if err != nil {
		return 0, fmt.Errorf("无效的分块大小 %q", s)
	}
	v := n * mult
	if n != 0 && v/n != mult {
		return 0, errors.New("分块大小超出范围")
	}
	if v < cbx2format.MinChunkSize || v > cbx2format.MaxChunkSize {
		return 0, errors.New("分块大小必须在 64K 到 64M 之间")
	}
	return uint32(v), nil
}

func parseUint(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty number")
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("invalid digit")
		}
		d := uint64(c - '0')
		if n > (^uint64(0)-d)/10 {
			return 0, errors.New("overflow")
		}
		n = n*10 + d
	}
	return n, nil
}

// DescribeInput stats path and fills in the dialog result fields.
func DescribeInput(mode, path string) (*PickedInput, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("未选择文件")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取文件信息：%w", err)
	}
	if st.IsDir() {
		return nil, errors.New("请选择单个文件，而不是文件夹")
	}
	p := &PickedInput{
		Path:   path,
		Name:   filepath.Base(path),
		Size:   st.Size(),
		Format: detectFormat(path),
	}
	switch mode {
	case "encrypt":
		p.DefaultOutput = path + ".cbx2"
	case "cryptfile":
		p.DefaultOutput = defaultDecryptOutput(path)
	}
	return p, nil
}

// ---------------------------------------------------------------------------
// Credential handling for CBX2.
// ---------------------------------------------------------------------------

func normalizeCredMode(mode string) string {
	switch mode {
	case "", "password":
		return "password"
	case "recoveryFile":
		return "recoveryFile"
	case "recoveryKey":
		return "recoveryKey"
	default:
		return ""
	}
}

func validateCred(mode, password, recoveryFile, recoveryKey string) error {
	switch mode {
	case "password":
		if password == "" {
			return errors.New("请输入密码")
		}
	case "recoveryFile":
		if strings.TrimSpace(recoveryFile) == "" {
			return errors.New("请选择恢复记录文件")
		}
	case "recoveryKey":
		if strings.TrimSpace(recoveryKey) == "" {
			return errors.New("请输入恢复密钥")
		}
	default:
		return errors.New("未知的解锁方式")
	}
	return nil
}

// readFileID reads the 16-byte file_id from a CBX2 header without validating
// the rest of the file.
func readFileID(path string) ([16]byte, bool) {
	var id [16]byte
	f, err := os.Open(path)
	if err != nil {
		return id, false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != cbx2format.Magic {
		return id, false
	}
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		return id, false
	}
	if _, err := io.ReadFull(f, id[:]); err != nil {
		return id, false
	}
	return id, true
}

// findMatchingRecoveryRecord looks for a persisted recovery record in the
// default recovery directory whose file_id matches the container at path.
func findMatchingRecoveryRecord(path string) string {
	id, ok := readFileID(path)
	if !ok {
		return ""
	}
	dir, err := recovery.ResolveDir("")
	if err != nil {
		return ""
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	want := hex.EncodeToString(id[:])
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), recovery.RecordSuffix) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		rec, _, err := recovery.Load(p)
		if err != nil {
			continue
		}
		if rec.FileID != "" && strings.EqualFold(rec.FileID, want) {
			return p
		}
	}
	return ""
}

// openWithRecoveryFile unlocks a CBX2 container with a recovery record (or a
// bare recovery key file), checking that the record belongs to the container.
func openWithRecoveryFile(path string, f io.ReaderAt, size int64, explicit string) (*cbx2vault.Reader, recovery.Record, error) {
	rec, key, err := recovery.Load(explicit)
	if err != nil {
		return nil, recovery.Record{}, fmt.Errorf("无法加载恢复记录文件：%w", err)
	}
	defer key.Wipe()
	if rec.FileID != "" {
		if id, ok := readFileID(path); ok && !strings.EqualFold(rec.FileID, hex.EncodeToString(id[:])) {
			return nil, recovery.Record{}, errors.New("该恢复记录不属于这个加密文件（file_id 不匹配）")
		}
	}
	r, err := cbx2vault.OpenWithRecovery(f, size, key)
	if err != nil {
		return nil, recovery.Record{}, err
	}
	return r, rec, nil
}

// openCBX2Unlock opens a CBX2 container using the selected credential mode.
func openCBX2Unlock(ctx context.Context, t *Task, path string, f *os.File, size int64, mode, password, recoveryFile, recoveryKey string, autoFallback bool) (*cbx2vault.Reader, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	switch mode {
	case "password":
		t.setPhase("正在派生密钥（Argon2id）并验证密码…")
		pw := []byte(password)
		r, err := cbx2vault.Open(f, size, pw)
		wipeBytes(pw)
		if err == nil {
			return r, "password", nil
		}
		if !autoFallback || !errors.Is(err, cbx2vault.ErrAuth) {
			return nil, "", err
		}
		t.setPhase("密码验证失败，正在查找匹配的本机恢复记录…")
		recPath := findMatchingRecoveryRecord(path)
		if recPath == "" {
			return nil, "", err
		}
		r2, _, rerr := openWithRecoveryFile(path, f, size, recPath)
		if rerr != nil {
			return nil, "", err
		}
		return r2, "recovery-auto:" + recPath, nil
	case "recoveryFile":
		if strings.TrimSpace(recoveryFile) == "" {
			return nil, "", errors.New("请选择恢复记录文件")
		}
		t.setPhase("正在使用恢复记录解锁…")
		r, _, err := openWithRecoveryFile(path, f, size, strings.TrimSpace(recoveryFile))
		if err != nil {
			return nil, "", err
		}
		return r, "recovery", nil
	case "recoveryKey":
		key, err := recovery.Parse(recoveryKey)
		if err != nil {
			return nil, "", fmt.Errorf("恢复密钥无效：%w", err)
		}
		defer key.Wipe()
		t.setPhase("正在使用恢复密钥解锁…")
		r, err := cbx2vault.OpenWithRecovery(f, size, key)
		if err != nil {
			return nil, "", err
		}
		return r, "recoveryKey", nil
	default:
		return nil, "", errors.New("未知的解锁方式")
	}
}

// ---------------------------------------------------------------------------
// Encryption.
// ---------------------------------------------------------------------------

// StartEncrypt validates parameters and starts a CBX2 encryption task.
func (m *Manager) StartEncrypt(p EncryptParams) (SubmitResult, error) {
	input := strings.TrimSpace(p.Input)
	if input == "" {
		return SubmitResult{}, errors.New("请选择要加密的文件")
	}
	st, err := os.Stat(input)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("无法读取输入文件：%w", err)
	}
	if st.IsDir() {
		return SubmitResult{}, errors.New("暂不支持加密文件夹，请选择单个文件")
	}
	output := strings.TrimSpace(p.Output)
	if output == "" {
		output = input + ".cbx2"
	}
	if fileio.SamePath(input, output) {
		return SubmitResult{}, errors.New("输出路径不能与输入文件相同")
	}
	if dir := filepath.Dir(output); dir != "" {
		if d, derr := os.Stat(dir); derr != nil || !d.IsDir() {
			return SubmitResult{}, fmt.Errorf("输出目录不存在：%s", dir)
		}
	}
	if _, err := os.Lstat(output); err == nil && !p.Force {
		return SubmitResult{NeedOverwrite: true, Output: output}, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SubmitResult{}, fmt.Errorf("无法检查输出路径：%w", err)
	}
	if p.Password == "" {
		return SubmitResult{}, errors.New("密码不能为空")
	}
	profile, err := cbx2format.LookupProfile(p.KDF)
	if err != nil {
		return SubmitResult{}, errors.New("未知的密钥派生强度档位")
	}
	chunkSize, err := parseChunkSize(p.ChunkSize)
	if err != nil {
		return SubmitResult{}, err
	}
	recDir := ""
	if p.Recovery {
		recDir, err = recovery.ResolveDir(strings.TrimSpace(p.RecoveryDir))
		if err != nil {
			return SubmitResult{}, fmt.Errorf("无法准备恢复记录目录：%w", err)
		}
	}
	id := m.start("encrypt", func(ctx context.Context, t *Task) (any, error) {
		return doEncrypt(ctx, t, p, input, output, st, profile, chunkSize, recDir)
	})
	return SubmitResult{TaskID: id, Output: output}, nil
}

func doEncrypt(ctx context.Context, t *Task, p EncryptParams, input, output string, st os.FileInfo, profile cbx2format.KDFProfile, chunkSize uint32, recDir string) (EncryptResult, error) {
	var out EncryptResult
	t.setPhase("正在派生密钥（Argon2id）…")
	in, err := os.Open(input)
	if err != nil {
		return out, fmt.Errorf("无法打开输入文件：%w", err)
	}
	defer in.Close()

	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return out, fmt.Errorf("无法在输出目录创建临时文件：%w", err)
	}
	defer af.Abort()

	password := []byte(p.Password)
	res, err := cbx2vault.Encrypt(
		&ctxReader{ctx: ctx, r: in},
		&ctxWriteSeeker{ctx: ctx, ws: af.File()},
		password,
		cbx2vault.EncryptOptions{
			Profile:      profile,
			ChunkSize:    chunkSize,
			Meta:         cbx2vault.Meta{Name: filepath.Base(input), Size: st.Size(), MTime: st.ModTime().Unix()},
			Recovery:     p.Recovery,
			RecoveryDir:  recDir,
			RecoveryName: filepath.Base(output),
			Progress: func(done, total int64) {
				t.progress(done, total, "正在加密数据…")
			},
		},
	)
	wipeBytes(password)
	if err != nil {
		return out, err
	}
	success := false
	defer func() {
		if !success {
			if res.HasRecovery && res.RecoveryFile != "" {
				_ = recovery.DeleteRecord(res.RecoveryFile)
			}
			res.Wipe()
		}
	}()
	if cerr := ctx.Err(); cerr != nil {
		return out, cerr
	}
	// Close the source before committing: Windows keeps the file locked while
	// it is open, which would break remove-source.
	if err := in.Close(); err != nil {
		return out, fmt.Errorf("读取输入文件失败：%w", err)
	}
	if err := af.Commit(output, p.Force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return out, errors.New("输出文件已存在，未覆盖")
		}
		return out, fmt.Errorf("无法写入输出文件：%w", err)
	}
	success = true

	out = EncryptResult{
		Output:    output,
		PlainSize: res.Meta.Size,
		Format:    "CBX2",
		KDF:       profile.Name,
		ChunkSize: chunkSize,
		FileID:    hex.EncodeToString(res.Header.FileID[:]),
		Recovery:  res.HasRecovery,
	}
	if st2, serr := os.Stat(output); serr == nil {
		out.FileSize = st2.Size()
	}
	if res.HasRecovery {
		out.RecoveryKey = res.RecoveryKey.String()
		out.RecoveryFile = res.RecoveryFile
		out.RecoveryDir = res.RecoveryDir
	}
	res.Wipe()
	if p.RemoveSource {
		if rerr := os.Remove(input); rerr != nil {
			out.Warning = "加密已完成，但无法删除源文件：" + rerr.Error()
		} else {
			out.Removed = true
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Decryption.
// ---------------------------------------------------------------------------

// StartDecrypt validates parameters and starts a decryption task.
func (m *Manager) StartDecrypt(p DecryptParams) (SubmitResult, error) {
	input := strings.TrimSpace(p.Input)
	if input == "" {
		return SubmitResult{}, errors.New("请选择要解密的文件")
	}
	st, err := os.Stat(input)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("无法读取输入文件：%w", err)
	}
	if st.IsDir() {
		return SubmitResult{}, errors.New("请选择单个文件，而不是文件夹")
	}
	formatName := detectFormat(input)
	if formatName == "" {
		return SubmitResult{}, errors.New("不是有效的 CBX 加密文件（未找到 CBX1 或 CBX2 文件头标记）")
	}
	output := strings.TrimSpace(p.Output)
	if output == "" {
		output = defaultDecryptOutput(input)
	}
	if fileio.SamePath(input, output) {
		return SubmitResult{}, errors.New("输出路径不能与输入文件相同")
	}
	if dir := filepath.Dir(output); dir != "" {
		if d, derr := os.Stat(dir); derr != nil || !d.IsDir() {
			return SubmitResult{}, fmt.Errorf("输出目录不存在：%s", dir)
		}
	}
	if _, err := os.Lstat(output); err == nil && !p.Force {
		return SubmitResult{NeedOverwrite: true, Output: output}, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SubmitResult{}, fmt.Errorf("无法检查输出路径：%w", err)
	}
	mode := normalizeCredMode(p.Mode)
	if err := validateCred(mode, p.Password, p.RecoveryFile, p.RecoveryKey); err != nil {
		return SubmitResult{}, err
	}
	if formatName == "CBX1" && mode != "password" {
		return SubmitResult{}, errors.New("旧版 CBX1 文件仅支持使用密码解锁")
	}
	id := m.start("decrypt", func(ctx context.Context, t *Task) (any, error) {
		return doDecrypt(ctx, t, p, input, output, formatName, st, mode)
	})
	return SubmitResult{TaskID: id, Output: output}, nil
}

func doDecrypt(ctx context.Context, t *Task, p DecryptParams, input, output, formatName string, st os.FileInfo, mode string) (DecryptResult, error) {
	var out DecryptResult
	in, err := os.Open(input)
	if err != nil {
		return out, fmt.Errorf("无法打开输入文件：%w", err)
	}
	defer in.Close()

	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return out, fmt.Errorf("无法在输出目录创建临时文件：%w", err)
	}
	defer af.Abort()

	var originalName string
	var plainSize, mtime int64
	var via string

	switch formatName {
	case "CBX2":
		reader, v, err := openCBX2Unlock(ctx, t, input, in, st.Size(), mode, p.Password, p.RecoveryFile, p.RecoveryKey, p.AutoFallback)
		if err != nil {
			return out, err
		}
		via = v
		meta := reader.Meta()
		originalName, plainSize, mtime = meta.Name, meta.Size, meta.MTime
		t.setPhase("正在解密数据…")
		if err := decryptCBX2To(ctx, reader, af, func(done, total int64) {
			t.progress(done, total, "正在解密数据…")
		}); err != nil {
			return out, err
		}
	case "CBX1":
		password := []byte(p.Password)
		defer wipeBytes(password)
		t.setPhase("正在派生密钥（Argon2id）…")
		meta, err := cbx1vault.DecryptStream(&ctxReader{ctx: ctx, r: in}, &ctxWriter{ctx: ctx, w: af}, password, cbx1vault.DecryptOptions{
			Progress: func(done, total int64) { t.progress(done, total, "正在解密数据…") },
		})
		if err != nil {
			return out, err
		}
		originalName, plainSize, mtime = meta.Name, meta.Size, meta.MTime
		via = "password"
	default:
		return out, errors.New("不支持的文件格式")
	}
	if cerr := ctx.Err(); cerr != nil {
		return out, cerr
	}
	if err := in.Close(); err != nil {
		return out, fmt.Errorf("读取输入文件失败：%w", err)
	}
	if err := af.Commit(output, p.Force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return out, errors.New("输出文件已存在，未覆盖")
		}
		return out, fmt.Errorf("无法写入输出文件：%w", err)
	}
	if mtime > 0 {
		mt := time.Unix(mtime, 0)
		_ = os.Chtimes(output, mt, mt)
	}
	out = DecryptResult{Output: output, OriginalName: originalName, Size: plainSize, Format: formatName, UnlockedWith: via}
	if p.RemoveSource {
		if rerr := os.Remove(input); rerr != nil {
			out.Warning = "解密已完成，但无法删除加密源文件：" + rerr.Error()
		} else {
			out.Removed = true
		}
	}
	return out, nil
}

// decryptCBX2To streams authenticated plaintext from r to w, reporting
// progress and stopping as soon as ctx is cancelled.
func decryptCBX2To(ctx context.Context, r *cbx2vault.Reader, w io.Writer, progress func(done, total int64)) error {
	buf := make([]byte, 1<<20)
	total := r.Size()
	if progress != nil {
		progress(0, total)
	}
	var off int64
	for off < total {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := r.ReadAt(buf, off)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			off += int64(n)
			if progress != nil {
				progress(off, total)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if off != total {
		return cbx2vault.ErrAuth
	}
	return nil
}

// ---------------------------------------------------------------------------
// Verification.
// ---------------------------------------------------------------------------

// StartVerify validates parameters and starts an integrity check task.
func (m *Manager) StartVerify(p VerifyParams) (SubmitResult, error) {
	input := strings.TrimSpace(p.Input)
	if input == "" {
		return SubmitResult{}, errors.New("请选择要校验的文件")
	}
	st, err := os.Stat(input)
	if err != nil {
		return SubmitResult{}, fmt.Errorf("无法读取文件：%w", err)
	}
	if st.IsDir() {
		return SubmitResult{}, errors.New("请选择单个文件，而不是文件夹")
	}
	formatName := detectFormat(input)
	if formatName == "" {
		return SubmitResult{}, errors.New("不是有效的 CBX 加密文件（未找到 CBX1 或 CBX2 文件头标记）")
	}
	mode := normalizeCredMode(p.Mode)
	if err := validateCred(mode, p.Password, p.RecoveryFile, p.RecoveryKey); err != nil {
		return SubmitResult{}, err
	}
	if formatName == "CBX1" && mode != "password" {
		return SubmitResult{}, errors.New("旧版 CBX1 文件仅支持使用密码解锁")
	}
	id := m.start("verify", func(ctx context.Context, t *Task) (any, error) {
		return doVerify(ctx, t, p, input, formatName, st, mode)
	})
	return SubmitResult{TaskID: id}, nil
}

func doVerify(ctx context.Context, t *Task, p VerifyParams, input, formatName string, st os.FileInfo, mode string) (VerifyResult, error) {
	var out VerifyResult
	in, err := os.Open(input)
	if err != nil {
		return out, fmt.Errorf("无法打开输入文件：%w", err)
	}
	defer in.Close()

	switch formatName {
	case "CBX2":
		reader, via, err := openCBX2Unlock(ctx, t, input, in, st.Size(), mode, p.Password, p.RecoveryFile, p.RecoveryKey, p.AutoFallback)
		if err != nil {
			return out, err
		}
		meta := reader.Meta()
		t.setPhase("正在校验数据块…")
		if err := decryptCBX2To(ctx, reader, io.Discard, func(done, total int64) {
			t.progress(done, total, "正在校验数据块…")
		}); err != nil {
			return out, err
		}
		out = VerifyResult{Format: "CBX2", OriginalName: meta.Name, Size: meta.Size, Chunks: reader.ChunkCount(), UnlockedWith: via}
	case "CBX1":
		password := []byte(p.Password)
		defer wipeBytes(password)
		t.setPhase("正在派生密钥（Argon2id）…")
		meta, err := cbx1vault.DecryptStream(&ctxReader{ctx: ctx, r: in}, &ctxWriter{ctx: ctx, w: io.Discard}, password, cbx1vault.DecryptOptions{
			Progress: func(done, total int64) { t.progress(done, total, "正在校验数据块…") },
		})
		if err != nil {
			return out, err
		}
		out = VerifyResult{Format: "CBX1", OriginalName: meta.Name, Size: meta.Size, UnlockedWith: "password"}
	default:
		return out, errors.New("不支持的文件格式")
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Inspect.
// ---------------------------------------------------------------------------

// StartInspect validates parameters and starts a header inspection task.
func (m *Manager) StartInspect(p InspectParams) (SubmitResult, error) {
	input := strings.TrimSpace(p.Input)
	if input == "" {
		return SubmitResult{}, errors.New("请选择要查看的文件")
	}
	if _, err := os.Stat(input); err != nil {
		return SubmitResult{}, fmt.Errorf("无法读取文件：%w", err)
	}
	id := m.start("inspect", func(ctx context.Context, t *Task) (any, error) {
		return doInspect(ctx, t, p)
	})
	return SubmitResult{TaskID: id}, nil
}

func doInspect(ctx context.Context, t *Task, p InspectParams) (InspectResult, error) {
	var out InspectResult
	input := strings.TrimSpace(p.Input)
	st, err := os.Stat(input)
	if err != nil {
		return out, fmt.Errorf("无法读取文件：%w", err)
	}
	if st.IsDir() {
		return out, errors.New("请选择单个文件，而不是文件夹")
	}
	formatName := detectFormat(input)
	if formatName == "" {
		return out, errors.New("不是有效的 CBX 加密文件（未找到 CBX1 或 CBX2 文件头标记）")
	}
	f, err := os.Open(input)
	if err != nil {
		return out, fmt.Errorf("无法打开文件：%w", err)
	}
	defer f.Close()

	t.setPhase("正在读取文件头…")
	switch formatName {
	case "CBX2":
		h, err := cbx2vault.InspectHeader(f)
		if err != nil {
			return out, err
		}
		layout, err := h.Layout()
		if err != nil {
			return out, err
		}
		ps := int64(h.PlainSize)
		_, _, hasRec := h.FindSlot(cbx2format.SlotTypeRecovery)
		out = InspectResult{
			Format:       "CBX2",
			Version:      int(h.Version),
			KDF:          "argon2id",
			AEAD:         "aes-256-gcm",
			Profile:      h.ProfileFromHeader(),
			ArgonTime:    h.ArgonTime,
			ArgonMemKiB:  h.ArgonMem,
			ArgonPar:     h.ArgonPar,
			ChunkSize:    h.ChunkSize,
			MetaLen:      h.MetaLen,
			FileID:       hex.EncodeToString(h.FileID[:]),
			PlainSize:    &ps,
			FileSize:     st.Size(),
			Chunks:       layout.ChunkCount,
			Slots:        int(h.SlotCount),
			SlotTypes:    h.SlotNames(),
			RecoverySlot: hasRec,
		}
		if p.Password != "" {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			t.setPhase("正在验证密码并读取加密元数据…")
			password := []byte(p.Password)
			r, err := cbx2vault.Open(f, st.Size(), password)
			wipeBytes(password)
			if err != nil {
				return out, err
			}
			meta := r.Meta()
			out.Meta = &MetaInfo{Name: meta.Name, Size: meta.Size, MTime: meta.MTime}
		}
	case "CBX1":
		h, err := cbx1vault.InspectHeader(f)
		if err != nil {
			return out, err
		}
		var chunks uint64
		overhead := int64(cbx1format.HeaderSize) + int64(cbx1format.MetaNonceSize) + int64(h.MetaLen)
		if dataLen := st.Size() - overhead; dataLen >= cbx1format.TagSize {
			chunks = uint64((dataLen + int64(h.ChunkSize) - 1) / int64(h.ChunkSize))
		}
		out = InspectResult{
			Format:      "CBX1",
			Version:     int(h.Version),
			KDF:         "argon2id",
			AEAD:        "xchacha20-poly1305",
			Profile:     h.ProfileFromHeader(),
			ArgonTime:   h.ArgonTime,
			ArgonMemKiB: h.ArgonMem,
			ArgonPar:    h.ArgonPar,
			ChunkSize:   h.ChunkSize,
			MetaLen:     h.MetaLen,
			FileSize:    st.Size(),
			Chunks:      chunks,
		}
		if p.Password != "" {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			t.setPhase("正在验证密码并读取加密元数据…")
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return out, err
			}
			password := []byte(p.Password)
			meta, _, err := cbx1vault.DecryptMeta(f, password)
			wipeBytes(password)
			if err != nil {
				return out, err
			}
			out.Meta = &MetaInfo{Name: meta.Name, Size: meta.Size, MTime: meta.MTime}
			sz := meta.Size
			out.PlainSize = &sz
		}
	default:
		return out, errors.New("不支持的文件格式")
	}
	return out, nil
}
