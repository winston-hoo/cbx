package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cbx1format "cbx/internal/cbx1/format"
	cbx1vault "cbx/internal/cbx1/vault"
	cbx2vault "cbx/internal/cbx2/vault"
)

const testPassword = "correct horse battery staple"

func waitTask(t *testing.T, m *Manager, id string) Snapshot {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		snap, err := m.Snapshot(id)
		if err != nil {
			t.Fatalf("Snapshot(%q): %v", id, err)
		}
		if snap.Status != "running" {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("task %q did not finish in time: %+v", id, snap)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func submitEncrypt(t *testing.T, m *Manager, p EncryptParams) Snapshot {
	t.Helper()
	sub, err := m.StartEncrypt(p)
	if err != nil {
		t.Fatalf("StartEncrypt: %v", err)
	}
	if sub.TaskID == "" {
		t.Fatalf("StartEncrypt returned no task id: %+v", sub)
	}
	return waitTask(t, m, sub.TaskID)
}

func submitDecrypt(t *testing.T, m *Manager, p DecryptParams) Snapshot {
	t.Helper()
	sub, err := m.StartDecrypt(p)
	if err != nil {
		t.Fatalf("StartDecrypt: %v", err)
	}
	return waitTask(t, m, sub.TaskID)
}

func decodeResult[T any](t *testing.T, snap Snapshot) T {
	t.Helper()
	if snap.Status != "done" {
		t.Fatalf("task status = %q, error = %q, want done", snap.Status, snap.Error)
	}
	var out T
	raw, err := json.Marshal(snap.Result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	return out
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	dir := t.TempDir()
	recDir := filepath.Join(t.TempDir(), "recovery")
	t.Setenv("CBX_RECOVERY_DIR", recDir)

	plain := bytes.Repeat([]byte("The quick brown fox jumps over 13 lazy dogs. "), 3000)
	input := filepath.Join(dir, "secret.bin")
	writeFile(t, input, plain)

	m := NewManager()
	sub, err := m.StartEncrypt(EncryptParams{
		Input: input, Output: filepath.Join(dir, "secret.bin.cbx2"),
		Password: testPassword, KDF: "standard", ChunkSize: "64K",
		Recovery: true,
	})
	if err != nil {
		t.Fatalf("StartEncrypt: %v", err)
	}
	enc := decodeResult[EncryptResult](t, waitTask(t, m, sub.TaskID))
	if enc.Format != "CBX2" || enc.PlainSize != int64(len(plain)) || enc.ChunkSize != 64<<10 {
		t.Fatalf("unexpected encrypt result: %+v", enc)
	}
	if !enc.Recovery || enc.RecoveryKey == "" || enc.RecoveryFile == "" {
		t.Fatalf("recovery info missing: %+v", enc)
	}
	if !strings.HasPrefix(enc.RecoveryFile, recDir) {
		t.Fatalf("recovery file %q not in %q", enc.RecoveryFile, recDir)
	}
	if _, err := os.Stat(enc.RecoveryFile); err != nil {
		t.Fatalf("recovery file not on disk: %v", err)
	}
	cipher1 := readFile(t, enc.Output)
	if bytes.Equal(cipher1, plain) {
		t.Fatal("ciphertext equals plaintext")
	}
	if !bytes.HasPrefix(cipher1, []byte("CBX2")) {
		t.Fatalf("missing CBX2 magic")
	}

	// Encrypting again must produce different ciphertext (fresh salt/keys).
	sub2, err := m.StartEncrypt(EncryptParams{
		Input: input, Output: filepath.Join(dir, "second.bin.cbx2"),
		Password: testPassword, KDF: "standard", ChunkSize: "64K",
	})
	if err != nil {
		t.Fatalf("StartEncrypt second: %v", err)
	}
	enc2 := decodeResult[EncryptResult](t, waitTask(t, m, sub2.TaskID))
	if bytes.Equal(readFile(t, enc2.Output), cipher1) {
		t.Fatal("two encryptions produced identical ciphertext")
	}
	if enc2.RecoveryKey == enc.RecoveryKey {
		t.Fatal("two encryptions reused a recovery key")
	}

	// Decrypt with password.
	outPath := filepath.Join(dir, "secret.out")
	dec := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{
		Input: enc.Output, Output: outPath, Mode: "password", Password: testPassword,
	}))
	if dec.OriginalName != "secret.bin" || dec.Size != int64(len(plain)) || dec.Format != "CBX2" || dec.UnlockedWith != "password" {
		t.Fatalf("unexpected decrypt result: %+v", dec)
	}
	if !bytes.Equal(readFile(t, outPath), plain) {
		t.Fatal("decrypted data does not match original")
	}

	// Default output path: strip the .cbx2 suffix next to the container.
	subDir := filepath.Join(dir, "default-out")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sub3, err := m.StartEncrypt(EncryptParams{Input: input, Output: filepath.Join(subDir, "auto.cbx2"), Password: testPassword})
	if err != nil {
		t.Fatalf("StartEncrypt for default output: %v", err)
	}
	enc3 := decodeResult[EncryptResult](t, waitTask(t, m, sub3.TaskID))
	sub4, err := m.StartDecrypt(DecryptParams{Input: enc3.Output, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartDecrypt default output: %v", err)
	}
	dec3 := decodeResult[DecryptResult](t, waitTask(t, m, sub4.TaskID))
	if dec3.Output != filepath.Join(subDir, "auto") {
		t.Fatalf("default output = %q", dec3.Output)
	}
	if !bytes.Equal(readFile(t, dec3.Output), plain) {
		t.Fatal("default-output decrypted data mismatch")
	}
}

func TestDecryptWrongPasswordNoFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "a.txt")
	writeFile(t, input, []byte("hello world"))
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword, Recovery: true}))

	snap := submitDecrypt(t, m, DecryptParams{
		Input: enc.Output, Output: filepath.Join(dir, "a.out"), Mode: "password", Password: "wrong password", AutoFallback: false,
	})
	if snap.Status != "error" {
		t.Fatalf("status = %q, want error", snap.Status)
	}
	if !strings.Contains(snap.Error, "密码或恢复密钥不正确") {
		t.Fatalf("error = %q, want friendly auth error", snap.Error)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("output must not exist after failed decrypt: %v", err)
	}
}

func TestDecryptAutoRecoveryFallback(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "note.txt")
	content := []byte("recover me with the persisted record")
	writeFile(t, input, content)
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword, Recovery: true}))

	outPath := filepath.Join(dir, "recovered.txt")
	dec := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{
		Input: enc.Output, Output: outPath, Mode: "password", Password: "forgotten", AutoFallback: true,
	}))
	if !strings.HasPrefix(dec.UnlockedWith, "recovery-auto:") {
		t.Fatalf("UnlockedWith = %q, want recovery-auto:", dec.UnlockedWith)
	}
	if !bytes.Equal(readFile(t, outPath), content) {
		t.Fatal("auto-recovered data mismatch")
	}
}

func TestDecryptRecoveryModes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "doc.bin")
	content := []byte("recovery via explicit record and bare key")
	writeFile(t, input, content)
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword, Recovery: true}))

	// Explicit recovery record file.
	out1 := filepath.Join(dir, "doc1.bin")
	dec1 := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{
		Input: enc.Output, Output: out1, Mode: "recoveryFile", RecoveryFile: enc.RecoveryFile,
	}))
	if dec1.UnlockedWith != "recovery" || !bytes.Equal(readFile(t, out1), content) {
		t.Fatalf("recoveryFile decrypt failed: %+v", dec1)
	}

	// Typed recovery key (lowercase should be tolerated by Parse).
	typed := strings.ToLower(enc.RecoveryKey)
	out2 := filepath.Join(dir, "doc2.bin")
	dec2 := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{
		Input: enc.Output, Output: out2, Mode: "recoveryKey", RecoveryKey: typed,
	}))
	if dec2.UnlockedWith != "recoveryKey" || !bytes.Equal(readFile(t, out2), content) {
		t.Fatalf("recoveryKey decrypt failed: %+v", dec2)
	}

	// Garbage recovery key.
	snap := submitDecrypt(t, m, DecryptParams{Input: enc.Output, Output: filepath.Join(dir, "doc3.bin"), Mode: "recoveryKey", RecoveryKey: "NOPE"})
	if snap.Status != "error" || !strings.Contains(snap.Error, "恢复密钥无效") {
		t.Fatalf("bad recovery key: status=%q error=%q", snap.Status, snap.Error)
	}

	// Recovery record for a different file must be rejected.
	other := filepath.Join(dir, "other.txt")
	writeFile(t, other, []byte("another file"))
	encOther := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: other, Password: testPassword, Recovery: true}))
	snap = submitDecrypt(t, m, DecryptParams{Input: encOther.Output, Output: filepath.Join(dir, "other.out"), Mode: "recoveryFile", RecoveryFile: enc.RecoveryFile})
	if snap.Status != "error" || !strings.Contains(snap.Error, "不属于这个加密文件") {
		t.Fatalf("mismatched recovery record: status=%q error=%q", snap.Status, snap.Error)
	}
}

func TestVerifyAndInspect(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "data.bin")
	content := bytes.Repeat([]byte{0xAB, 0xCD, 0xEF, 0x01}, 40000) // 160 KB -> 3 chunks at 64K
	writeFile(t, input, content)
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{
		Input: input, Password: testPassword, KDF: "strong", ChunkSize: "64K", Recovery: true,
	}))

	// Verify OK.
	sub, err := m.StartVerify(VerifyParams{Input: enc.Output, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartVerify: %v", err)
	}
	ver := decodeResult[VerifyResult](t, waitTask(t, m, sub.TaskID))
	if ver.Format != "CBX2" || ver.Size != int64(len(content)) || ver.Chunks != 3 || ver.OriginalName != "data.bin" || ver.UnlockedWith != "password" {
		t.Fatalf("unexpected verify result: %+v", ver)
	}

	// Inspect header without password.
	sub, err = m.StartInspect(InspectParams{Input: enc.Output})
	if err != nil {
		t.Fatalf("StartInspect: %v", err)
	}
	ins := decodeResult[InspectResult](t, waitTask(t, m, sub.TaskID))
	if ins.Format != "CBX2" || ins.Version != 2 || ins.KDF != "argon2id" || ins.AEAD != "aes-256-gcm" || ins.Profile != "strong" {
		t.Fatalf("unexpected inspect header: %+v", ins)
	}
	if ins.PlainSize == nil || *ins.PlainSize != int64(len(content)) || ins.ChunkSize != 64<<10 || ins.Chunks != 3 {
		t.Fatalf("unexpected inspect layout: %+v", ins)
	}
	if ins.Slots != 2 || !ins.RecoverySlot || len(ins.SlotTypes) != 2 || ins.FileID == "" {
		t.Fatalf("unexpected slot info: %+v", ins)
	}
	if ins.Meta != nil {
		t.Fatalf("metadata should be nil without password: %+v", ins.Meta)
	}
	if ins.ArgonTime != 4 || ins.ArgonMemKiB != 256<<10 || ins.ArgonPar != 1 {
		t.Fatalf("unexpected argon params: %+v", ins)
	}

	// Inspect with password: metadata is decrypted.
	sub, err = m.StartInspect(InspectParams{Input: enc.Output, Password: testPassword})
	if err != nil {
		t.Fatalf("StartInspect with password: %v", err)
	}
	ins = decodeResult[InspectResult](t, waitTask(t, m, sub.TaskID))
	if ins.Meta == nil || ins.Meta.Name != "data.bin" || ins.Meta.Size != int64(len(content)) {
		t.Fatalf("unexpected inspect metadata: %+v", ins.Meta)
	}

	// Inspect with wrong password.
	sub, err = m.StartInspect(InspectParams{Input: enc.Output, Password: "wrong"})
	if err != nil {
		t.Fatalf("StartInspect wrong password: %v", err)
	}
	snap := waitTask(t, m, sub.TaskID)
	if snap.Status != "error" || !strings.Contains(snap.Error, "密码或恢复密钥不正确") {
		t.Fatalf("inspect wrong password: status=%q error=%q", snap.Status, snap.Error)
	}

	// Tamper with the last byte of the ciphertext: verify must fail auth.
	raw := readFile(t, enc.Output)
	raw[len(raw)-1] ^= 0xFF
	tampered := filepath.Join(dir, "tampered.cbx2")
	writeFile(t, tampered, raw)
	sub, err = m.StartVerify(VerifyParams{Input: tampered, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartVerify tampered: %v", err)
	}
	snap = waitTask(t, m, sub.TaskID)
	if snap.Status != "error" || !strings.Contains(snap.Error, "密码或恢复密钥不正确") {
		t.Fatalf("tampered verify: status=%q error=%q", snap.Status, snap.Error)
	}

	// Truncated file.
	truncated := filepath.Join(dir, "truncated.cbx2")
	writeFile(t, truncated, raw[:len(raw)/2])
	sub, err = m.StartVerify(VerifyParams{Input: truncated, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartVerify truncated: %v", err)
	}
	snap = waitTask(t, m, sub.TaskID)
	if snap.Status != "error" {
		t.Fatalf("truncated verify should error, got %q", snap.Status)
	}
}

func TestVerifyWithRecoveryRecord(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "v.bin")
	writeFile(t, input, []byte("verify with recovery record"))
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword, Recovery: true}))

	sub, err := m.StartVerify(VerifyParams{Input: enc.Output, Mode: "recoveryKey", RecoveryKey: enc.RecoveryKey})
	if err != nil {
		t.Fatalf("StartVerify: %v", err)
	}
	ver := decodeResult[VerifyResult](t, waitTask(t, m, sub.TaskID))
	if ver.UnlockedWith != "recoveryKey" || ver.Size != int64(len("verify with recovery record")) {
		t.Fatalf("unexpected verify result: %+v", ver)
	}
}

func TestOverwriteConflictFlow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "o.txt")
	writeFile(t, input, []byte("overwrite flow"))
	m := NewManager()

	sub, err := m.StartEncrypt(EncryptParams{Input: input, Output: filepath.Join(dir, "existing.cbx2"), Password: testPassword})
	if err != nil {
		t.Fatalf("StartEncrypt: %v", err)
	}
	first := decodeResult[EncryptResult](t, waitTask(t, m, sub.TaskID))

	// Second attempt without Force must not start a task.
	res, err := m.StartEncrypt(EncryptParams{Input: input, Output: first.Output, Password: testPassword})
	if err != nil {
		t.Fatalf("StartEncrypt conflict: %v", err)
	}
	if !res.NeedOverwrite || res.TaskID != "" || res.Output != first.Output {
		t.Fatalf("expected NeedOverwrite, got %+v", res)
	}
	if _, err := m.Snapshot(res.TaskID); err == nil {
		t.Fatal("no task should exist for conflict result")
	}

	// With Force it overwrites and the new file decrypts.
	sub2, err := m.StartEncrypt(EncryptParams{Input: input, Output: first.Output, Password: testPassword, Force: true})
	if err != nil {
		t.Fatalf("StartEncrypt force: %v", err)
	}
	second := decodeResult[EncryptResult](t, waitTask(t, m, sub2.TaskID))
	if second.FileID == first.FileID {
		t.Fatal("forced overwrite did not produce a new file")
	}
	// Same check for decrypt.
	outPath := filepath.Join(dir, "o.out")
	writeFile(t, outPath, []byte("old contents"))
	conflict, err := m.StartDecrypt(DecryptParams{Input: second.Output, Output: outPath, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartDecrypt conflict: %v", err)
	}
	if !conflict.NeedOverwrite || conflict.TaskID != "" {
		t.Fatalf("expected decrypt NeedOverwrite, got %+v", conflict)
	}
	if string(readFile(t, outPath)) != "old contents" {
		t.Fatal("existing output was modified before confirmation")
	}
}

func TestRemoveSourceAfterEncryptAndDecrypt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "move.txt")
	content := []byte("remove source after success")
	writeFile(t, input, content)
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword, RemoveSource: true}))
	if !enc.Removed {
		t.Fatalf("encrypt did not report removed: %+v", enc)
	}
	if _, err := os.Stat(input); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source still exists after encrypt: %v", err)
	}
	outPath := filepath.Join(dir, "back.txt")
	dec := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{Input: enc.Output, Output: outPath, Mode: "password", Password: testPassword, RemoveSource: true}))
	if !dec.Removed {
		t.Fatalf("decrypt did not report removed: %+v", dec)
	}
	if _, err := os.Stat(enc.Output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("encrypted source still exists after decrypt: %v", err)
	}
	if !bytes.Equal(readFile(t, outPath), content) {
		t.Fatal("content mismatch")
	}
}

func TestCBX1LegacyThroughDesktop(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	m := NewManager()

	// Build a CBX1 container using the legacy vault directly.
	plain := bytes.Repeat([]byte("legacy cbx1 payload "), 5000)
	cbxPath := filepath.Join(dir, "old.cbx")
	f, err := os.Create(cbxPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cbx1vault.EncryptStream(bytes.NewReader(plain), f, []byte(testPassword), cbx1vault.EncryptOptions{
		Profile:   cbx1format.Standard,
		ChunkSize: 64 << 10,
		Meta:      cbx1vault.Meta{Name: "old.bin", Size: int64(len(plain)), MTime: time.Now().Unix()},
	})
	f.Close()
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	// Decrypt with password.
	outPath := filepath.Join(dir, "old.out")
	dec := decodeResult[DecryptResult](t, submitDecrypt(t, m, DecryptParams{
		Input: cbxPath, Output: outPath, Mode: "password", Password: testPassword,
	}))
	if dec.Format != "CBX1" || dec.OriginalName != "old.bin" || dec.Size != int64(len(plain)) {
		t.Fatalf("unexpected decrypt result: %+v", dec)
	}
	if !bytes.Equal(readFile(t, outPath), plain) {
		t.Fatal("CBX1 decrypted data mismatch")
	}

	// Wrong password.
	snap := submitDecrypt(t, m, DecryptParams{Input: cbxPath, Output: filepath.Join(dir, "old2.out"), Mode: "password", Password: "bad"})
	if snap.Status != "error" || !strings.Contains(snap.Error, "密码或恢复密钥不正确") {
		t.Fatalf("CBX1 wrong password: status=%q error=%q", snap.Status, snap.Error)
	}

	// CBX1 rejects recovery modes.
	if _, err := m.StartDecrypt(DecryptParams{Input: cbxPath, Mode: "recoveryKey", RecoveryKey: "x"}); err == nil || !strings.Contains(err.Error(), "CBX1") {
		t.Fatalf("CBX1 recoveryKey mode should be rejected, got %v", err)
	}

	// Verify.
	sub, err := m.StartVerify(VerifyParams{Input: cbxPath, Mode: "password", Password: testPassword})
	if err != nil {
		t.Fatalf("StartVerify: %v", err)
	}
	ver := decodeResult[VerifyResult](t, waitTask(t, m, sub.TaskID))
	if ver.Format != "CBX1" || ver.Size != int64(len(plain)) || ver.OriginalName != "old.bin" {
		t.Fatalf("unexpected verify result: %+v", ver)
	}

	// Inspect without and with password.
	sub, err = m.StartInspect(InspectParams{Input: cbxPath})
	if err != nil {
		t.Fatalf("StartInspect: %v", err)
	}
	ins := decodeResult[InspectResult](t, waitTask(t, m, sub.TaskID))
	if ins.Format != "CBX1" || ins.Version != 1 || ins.KDF != "argon2id" || ins.AEAD != "xchacha20-poly1305" || ins.Profile != "standard" || ins.ChunkSize != 64<<10 {
		t.Fatalf("unexpected CBX1 inspect: %+v", ins)
	}
	if ins.Meta != nil {
		t.Fatalf("CBX1 inspect without password should have nil meta: %+v", ins.Meta)
	}
	sub, err = m.StartInspect(InspectParams{Input: cbxPath, Password: testPassword})
	if err != nil {
		t.Fatalf("StartInspect with password: %v", err)
	}
	ins = decodeResult[InspectResult](t, waitTask(t, m, sub.TaskID))
	if ins.Meta == nil || ins.Meta.Name != "old.bin" || ins.Meta.Size != int64(len(plain)) {
		t.Fatalf("unexpected CBX1 inspect meta: %+v", ins.Meta)
	}
}

func TestValidationErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	plain := filepath.Join(dir, "plain.txt")
	writeFile(t, plain, []byte("not encrypted at all, just plain text"))
	m := NewManager()

	if _, err := m.StartEncrypt(EncryptParams{}); err == nil {
		t.Fatal("empty input must fail")
	}
	if _, err := m.StartEncrypt(EncryptParams{Input: dir, Password: "x"}); err == nil {
		t.Fatal("directory input must fail")
	}
	if _, err := m.StartEncrypt(EncryptParams{Input: plain, Password: ""}); err == nil || !strings.Contains(err.Error(), "密码") {
		t.Fatalf("empty password must fail: %v", err)
	}
	if _, err := m.StartEncrypt(EncryptParams{Input: plain, Password: "x", KDF: "bogus"}); err == nil {
		t.Fatal("unknown KDF must fail")
	}
	for _, bad := range []string{"1K", "128M", "abc", "0"} {
		if _, err := m.StartEncrypt(EncryptParams{Input: plain, Password: "x", ChunkSize: bad}); err == nil {
			t.Fatalf("chunk size %q must be rejected", bad)
		}
	}
	for _, good := range []string{"64K", "64k", "1M", "2MB", "4MiB", "64M", ""} {
		if _, err := parseChunkSize(good); err != nil {
			t.Fatalf("chunk size %q should be accepted: %v", good, err)
		}
	}
	if _, err := m.StartEncrypt(EncryptParams{Input: plain, Output: plain, Password: "x"}); err == nil || !strings.Contains(err.Error(), "相同") {
		t.Fatalf("output == input must fail: %v", err)
	}
	if _, err := m.StartEncrypt(EncryptParams{Input: plain, Output: filepath.Join(dir, "nope", "out.cbx2"), Password: "x"}); err == nil {
		t.Fatal("missing output dir must fail")
	}
	// Recovery dir is actually a file.
	blocker := filepath.Join(dir, "blocker")
	writeFile(t, blocker, []byte("x"))
	if _, err := m.StartEncrypt(EncryptParams{Input: plain, Output: filepath.Join(dir, "p.cbx2"), Password: "x", Recovery: true, RecoveryDir: blocker}); err == nil {
		t.Fatal("unusable recovery dir must fail fast")
	}
	if _, err := os.Stat(filepath.Join(dir, "p.cbx2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no output should exist after fast failure: %v", err)
	}

	if _, err := m.StartDecrypt(DecryptParams{Input: plain, Password: "x"}); err == nil || !strings.Contains(err.Error(), "CBX") {
		t.Fatalf("non-CBX input must fail: %v", err)
	}
	if _, err := m.StartDecrypt(DecryptParams{Input: plain + "missing", Password: "x"}); err == nil {
		t.Fatal("missing input must fail")
	}
	if _, err := m.StartVerify(VerifyParams{Input: plain, Password: "x"}); err == nil {
		t.Fatal("verify non-CBX must fail")
	}
	sub, err := m.StartInspect(InspectParams{Input: plain})
	if err != nil {
		t.Fatalf("StartInspect: %v", err)
	}
	snap := waitTask(t, m, sub.TaskID)
	if snap.Status != "error" || !strings.Contains(snap.Error, "CBX") {
		t.Fatalf("inspect non-CBX: status=%q error=%q", snap.Status, snap.Error)
	}

	if _, err := m.Snapshot("nope"); err == nil {
		t.Fatal("Snapshot on unknown task must fail")
	}
	if err := m.Cancel("nope"); err == nil {
		t.Fatal("Cancel on unknown task must fail")
	}
}

func TestDescribeInputAndAppInfo(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", "")
	input := filepath.Join(dir, "movie.mkv")
	writeFile(t, input, []byte("0123456789"))

	p, err := DescribeInput("encrypt", input)
	if err != nil {
		t.Fatalf("DescribeInput(encrypt): %v", err)
	}
	if p.Name != "movie.mkv" || p.Size != 10 || p.DefaultOutput != input+".cbx2" || p.Format != "" {
		t.Fatalf("unexpected describe result: %+v", p)
	}
	c := filepath.Join(dir, "movie.mkv.cbx2")
	writeFile(t, c, []byte("CBX2...."))
	pc, err := DescribeInput("cryptfile", c)
	if err != nil {
		t.Fatalf("DescribeInput(cryptfile): %v", err)
	}
	if pc.Format != "CBX2" || pc.DefaultOutput != input {
		t.Fatalf("unexpected describe result for cbx2: %+v", pc)
	}

	info := NewManager().AppInfo()
	if info.Version == "" || info.DefaultRecoveryDir == "" {
		t.Fatalf("incomplete AppInfo: %+v", info)
	}
	if !strings.HasSuffix(info.DefaultRecoveryDir, filepath.Join(".cbx", "recovery")) {
		t.Fatalf("unexpected default recovery dir: %q", info.DefaultRecoveryDir)
	}
}

func TestCancelRunningTask(t *testing.T) {
	dir := t.TempDir()
	recDir := filepath.Join(t.TempDir(), "recovery")
	t.Setenv("CBX_RECOVERY_DIR", recDir)
	input := filepath.Join(dir, "big.bin")
	big := make([]byte, 48<<20)
	if err := os.WriteFile(input, big, 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	sub, err := m.StartEncrypt(EncryptParams{Input: input, Output: filepath.Join(dir, "big.cbx2"), Password: testPassword, KDF: "strong", ChunkSize: "64K", Recovery: true})
	if err != nil {
		t.Fatalf("StartEncrypt: %v", err)
	}
	_ = m.Cancel(sub.TaskID)
	snap := waitTask(t, m, sub.TaskID)
	switch snap.Status {
	case "cancelled":
		if _, err := os.Stat(sub.Output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancelled task left an output file: %v", err)
		}
		entries, _ := os.ReadDir(recDir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".recovery.json") {
				t.Fatalf("cancelled task left a recovery record: %s", e.Name())
			}
		}
	case "done":
		enc := decodeResult[EncryptResult](t, snap)
		if enc.PlainSize != int64(len(big)) {
			t.Fatalf("unexpected result: %+v", enc)
		}
	default:
		t.Fatalf("unexpected status: %+v", snap)
	}
}

func TestFriendlyErrorMapping(t *testing.T) {
	if got := friendlyErrorText(context.Canceled); !strings.Contains(got, "取消") {
		t.Fatalf("cancel text = %q", got)
	}
	if got := friendlyErrorText(errors.New("boom")); got != "boom" {
		t.Fatalf("plain error text = %q", got)
	}
}

func TestDecryptCBX2ToStreamsAndStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(t.TempDir(), "recovery"))
	input := filepath.Join(dir, "tiny.txt")
	writeFile(t, input, []byte("tiny payload"))
	m := NewManager()
	enc := decodeResult[EncryptResult](t, submitEncrypt(t, m, EncryptParams{Input: input, Password: testPassword}))

	f, err := os.Open(enc.Output)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := cbx2vault.Open(f, st.Size(), []byte(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := decryptCBX2To(context.Background(), reader, &buf, nil); err != nil {
		t.Fatalf("decryptCBX2To: %v", err)
	}
	if buf.String() != "tiny payload" {
		t.Fatalf("got %q", buf.String())
	}

	// A cancelled context must abort before writing anything.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	buf.Reset()
	if err := decryptCBX2To(ctx, reader, &buf, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: err = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("cancelled copy wrote %d bytes", buf.Len())
	}
}
