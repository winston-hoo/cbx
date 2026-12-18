package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runCmd runs the CLI against fake I/O and returns exit code, stdout, stderr.
func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := &Env{
		Ctx:       context.Background(),
		Stdin:     strings.NewReader(""),
		Stdout:    &out,
		Stderr:    &errb,
		IsTTY:     func() bool { return false },
		StderrTTY: func() bool { return false },
	}
	code := Run(args, env)
	return code, out.String(), errb.String()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func cbx2TestSetup(t *testing.T) (dir, src, pwFile, recDir string) {
	t.Helper()
	dir = t.TempDir()
	recDir = filepath.Join(dir, "rec")
	src = filepath.Join(dir, "sample.txt")
	writeFile(t, src, []byte(strings.Repeat("CBX2 CLI test payload 你好\n", 3000)))
	pwFile = filepath.Join(dir, "pw.txt")
	writeFile(t, pwFile, []byte("correct horse battery staple\n"))
	return
}

// encodeJSON extracts the first JSON object from s.
func decodeJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, s)
	}
	return m
}

func TestCBX2EncryptDecryptJSON(t *testing.T) {
	dir, src, pwFile, recDir := cbx2TestSetup(t)
	out := filepath.Join(dir, "sample.txt.cbx2")
	code, stdout, stderr := runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", recDir, "--password-file", pwFile, "--json")
	if code != ExitOK {
		t.Fatalf("encrypt2 exit=%d stderr=%s", code, stderr)
	}
	enc := decodeJSON(t, stdout)
	if enc["ok"] != true || enc["format"] != "CBX2" {
		t.Fatalf("unexpected encrypt JSON: %v", enc)
	}
	if enc["recovery"] != true || enc["recovery_persisted"] != true {
		t.Fatalf("recovery not reported as persisted: %v", enc)
	}
	recFile, _ := enc["recovery_file"].(string)
	if recFile == "" {
		t.Fatal("no recovery_file in JSON")
	}
	recKey, _ := enc["recovery_key"].(string)
	if recKey == "" {
		t.Fatal("no recovery_key in JSON")
	}
	if _, err := os.Stat(recFile); err != nil {
		t.Fatalf("recovery file missing on disk: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("encrypted output missing: %v", err)
	}
	// The recovery record must live in recDir, not next to the ciphertext.
	if filepath.Dir(recFile) != recDir {
		t.Fatalf("recovery file dir = %s, want %s", filepath.Dir(recFile), recDir)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".recovery.json") {
			t.Fatalf("recovery record leaked into ciphertext directory: %s", e.Name())
		}
	}

	// verify2 with password
	code, stdout, stderr = runCmd(t, "verify2", out, "--password-file", pwFile, "--json")
	if code != ExitOK {
		t.Fatalf("verify2 exit=%d stderr=%s", code, stderr)
	}
	if m := decodeJSON(t, stdout); m["ok"] != true {
		t.Fatalf("verify JSON: %v", m)
	}

	// inspect2 public fields (no password)
	code, stdout, stderr = runCmd(t, "inspect2", out, "--json")
	if code != ExitOK {
		t.Fatalf("inspect2 exit=%d stderr=%s", code, stderr)
	}
	ins := decodeJSON(t, stdout)
	if ins["recovery_slot"] != true || ins["slots"].(float64) != 2 {
		t.Fatalf("inspect JSON: %v", ins)
	}
	if ins["metadata"] != nil {
		t.Fatalf("inspect without password must not expose metadata: %v", ins)
	}

	// decrypt2 with password
	dec := filepath.Join(dir, "dec.txt")
	code, _, stderr = runCmd(t, "decrypt2", out, "-o", dec, "--password-file", pwFile, "--json")
	if code != ExitOK {
		t.Fatalf("decrypt2 exit=%d stderr=%s", code, stderr)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(dec)
	if !bytes.Equal(a, b) {
		t.Fatal("decrypted content differs from source")
	}

	// decrypt2 with the wrong password must exit 3 (no recovery dir configured).
	bad := filepath.Join(dir, "bad.txt")
	writeFile(t, bad, []byte("definitely wrong password\n"))
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(dir, "nowhere"))
	code, _, _ = runCmd(t, "decrypt2", out, "-o", filepath.Join(dir, "x.txt"), "--password-file", bad, "--quiet")
	if code != ExitAuth {
		t.Fatalf("wrong password exit = %d, want %d", code, ExitAuth)
	}
}

func TestCBX2RecoveryFlow(t *testing.T) {
	dir, src, pwFile, recDir := cbx2TestSetup(t)
	out := filepath.Join(dir, "sample.cbx2")
	code, stdout, stderr := runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", recDir, "--password-file", pwFile, "--json")
	if code != ExitOK {
		t.Fatalf("encrypt2 exit=%d stderr=%s", code, stderr)
	}
	enc := decodeJSON(t, stdout)
	recFile := enc["recovery_file"].(string)
	recKey := enc["recovery_key"].(string)

	// recover with explicit recovery-file, no password at all.
	recOut := filepath.Join(dir, "recovered.txt")
	code, _, stderr = runCmd(t, "recover", out, "-o", recOut, "--recovery-file", recFile, "--quiet")
	if code != ExitOK {
		t.Fatalf("recover exit=%d stderr=%s", code, stderr)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(recOut)
	if !bytes.Equal(a, b) {
		t.Fatal("recovered content differs")
	}

	// recover with auto-discovery in CBX_RECOVERY_DIR.
	t.Setenv("CBX_RECOVERY_DIR", recDir)
	autoOut := filepath.Join(dir, "auto.txt")
	code, _, stderr = runCmd(t, "recover", out, "-o", autoOut, "--quiet")
	if code != ExitOK {
		t.Fatalf("auto recover exit=%d stderr=%s", code, stderr)
	}
	b2, _ := os.ReadFile(autoOut)
	if !bytes.Equal(a, b2) {
		t.Fatal("auto-recovered content differs")
	}

	// decrypt2 with the wrong password falls back to the persisted record.
	bad := filepath.Join(dir, "bad.txt")
	writeFile(t, bad, []byte("wrong wrong wrong\n"))
	fbOut := filepath.Join(dir, "fallback.txt")
	code, stdout, stderr = runCmd(t, "decrypt2", out, "-o", fbOut, "--password-file", bad, "--json")
	if code != ExitOK {
		t.Fatalf("fallback decrypt exit=%d stderr=%s", code, stderr)
	}
	m := decodeJSON(t, stdout)
	if !strings.HasPrefix(m["unlocked_with"].(string), "recovery-auto:") {
		t.Fatalf("unlocked_with = %v", m["unlocked_with"])
	}
	b3, _ := os.ReadFile(fbOut)
	if !bytes.Equal(a, b3) {
		t.Fatal("fallback content differs")
	}

	// recover-info prints the same key that was persisted.
	code, stdout, stderr = runCmd(t, "recover-info", recFile, "--json")
	if code != ExitOK {
		t.Fatalf("recover-info exit=%d stderr=%s", code, stderr)
	}
	if m := decodeJSON(t, stdout); m["recovery_key"] != recKey {
		t.Fatalf("recover-info key mismatch: %v", m["recovery_key"])
	}

	// verify2 can also use the recovery record instead of the password.
	code, _, stderr = runCmd(t, "verify2", out, "--recovery-file", recFile, "--quiet")
	if code != ExitOK {
		t.Fatalf("verify2 via recovery exit=%d stderr=%s", code, stderr)
	}
}

func TestCBX2RecoveryRecordMismatchRejected(t *testing.T) {
	dir, src, pwFile, recDir := cbx2TestSetup(t)
	outA := filepath.Join(dir, "a.cbx2")
	outB := filepath.Join(dir, "b.cbx2")
	_, stdoutA, _ := runCmd(t, "encrypt2", src, "-o", outA, "--recovery-dir", recDir, "--password-file", pwFile, "--json")
	_, stdoutB, _ := runCmd(t, "encrypt2", src, "-o", outB, "--recovery-dir", recDir, "--password-file", pwFile, "--json")
	recA := decodeJSON(t, stdoutA)["recovery_file"].(string)
	_ = recA
	_ = decodeJSON(t, stdoutB)
	// Find A's record and try to use it with B.
	entries, _ := os.ReadDir(recDir)
	var recA2 string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "a-") {
			recA2 = filepath.Join(recDir, e.Name())
		}
	}
	if recA2 == "" {
		t.Fatal("could not locate A's recovery record")
	}
	code, _, stderr := runCmd(t, "recover", outB, "-o", filepath.Join(dir, "b.txt"), "--recovery-file", recA2, "--quiet")
	if code == ExitOK {
		t.Fatal("recovered B with A's recovery record")
	}
	if !strings.Contains(stderr, "different file") {
		t.Fatalf("unexpected error: %s", stderr)
	}
	// A wrong recovery key (well-formed but unrelated key) must be rejected.
	bareKey := filepath.Join(dir, "bare.key")
	writeFile(t, bareKey, []byte("0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000\n"))
	code, _, _ = runCmd(t, "recover", outA, "-o", filepath.Join(dir, "a.txt"), "--recovery-file", bareKey, "--quiet")
	if code == ExitOK {
		t.Fatal("recovered with an unrelated bare key")
	}
}

func TestCBX2EncryptConflictAndForce(t *testing.T) {
	dir, src, pwFile, recDir := cbx2TestSetup(t)
	out := filepath.Join(dir, "exists.cbx2")
	writeFile(t, out, []byte("already here"))
	code, _, _ := runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", recDir, "--password-file", pwFile, "--quiet")
	if code != ExitConflict {
		t.Fatalf("conflict exit = %d, want %d", code, ExitConflict)
	}
	if a, _ := os.ReadFile(out); string(a) != "already here" {
		t.Fatal("existing output was modified without --force")
	}
	code, _, stderr := runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", recDir, "--password-file", pwFile, "--force", "--quiet")
	if code != ExitOK {
		t.Fatalf("force exit=%d stderr=%s", code, stderr)
	}
	code, _, _ = runCmd(t, "verify2", out, "--password-file", pwFile, "--quiet")
	if code != ExitOK {
		t.Fatalf("verify after force exit=%d", code)
	}
}

func TestCBX2EncryptNoRecoveryDropsDefaultDir(t *testing.T) {
	dir, src, pwFile, _ := cbx2TestSetup(t)
	recDir := filepath.Join(dir, "should_not_exist")
	out := filepath.Join(dir, "norec.cbx2")
	code, stdout, stderr := runCmd(t, "encrypt2", src, "-o", out, "--recovery=false", "--recovery-dir", recDir, "--password-file", pwFile, "--json")
	if code != ExitOK {
		t.Fatalf("encrypt2 exit=%d stderr=%s", code, stderr)
	}
	m := decodeJSON(t, stdout)
	if m["recovery"] != false {
		t.Fatalf("recovery = %v, want false", m["recovery"])
	}
	if _, err := os.Stat(recDir); err == nil {
		entries, _ := os.ReadDir(recDir)
		if len(entries) > 0 {
			t.Fatal("recovery dir was populated despite --recovery=false")
		}
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("output missing: %v", err)
	}
	code, _, _ = runCmd(t, "verify2", out, "--password-file", pwFile, "--quiet")
	if code != ExitOK {
		t.Fatalf("verify exit=%d", code)
	}
}

func TestCBX2UnwritableRecoveryDirAborts(t *testing.T) {
	dir, src, pwFile, _ := cbx2TestSetup(t)
	blocker := filepath.Join(dir, "blocker")
	writeFile(t, blocker, []byte("not a directory"))
	out := filepath.Join(dir, "x.cbx2")
	code, _, stderr := runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", blocker, "--password-file", pwFile, "--quiet")
	if code == ExitOK {
		t.Fatal("encrypt2 succeeded although the recovery dir is unusable")
	}
	if !strings.Contains(stderr, "recovery") {
		t.Fatalf("error does not mention recovery: %s", stderr)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("encrypted output was published although recovery persistence failed")
	}
}

func TestCBX2WrongRecoveryFileErrors(t *testing.T) {
	dir, src, pwFile, recDir := cbx2TestSetup(t)
	out := filepath.Join(dir, "x.cbx2")
	runCmd(t, "encrypt2", src, "-o", out, "--recovery-dir", recDir, "--password-file", pwFile, "--quiet")

	code, _, stderr := runCmd(t, "recover", out, "-o", filepath.Join(dir, "o.txt"), "--recovery-file", filepath.Join(dir, "missing.json"), "--quiet")
	if code == ExitOK {
		t.Fatal("recover succeeded with a missing recovery file")
	}
	if !strings.Contains(stderr, "cannot load recovery file") {
		t.Fatalf("unexpected error: %s", stderr)
	}
	// No record anywhere: recover without --recovery-file must fail clearly.
	t.Setenv("CBX_RECOVERY_DIR", filepath.Join(dir, "emptyrec"))
	code, _, stderr = runCmd(t, "recover", out, "-o", filepath.Join(dir, "o2.txt"), "--quiet")
	if code == ExitOK {
		t.Fatal("recover succeeded without any record")
	}
	if !strings.Contains(stderr, "no recovery record") {
		t.Fatalf("unexpected error: %s", stderr)
	}
}

func TestCBX2HelpAndVersion(t *testing.T) {
	code, stdout, _ := runCmd(t, "version")
	if code != ExitOK {
		t.Fatalf("version exit=%d", code)
	}
	if !strings.Contains(stdout, "CBX2") || !strings.Contains(stdout, "legacy CBX1") {
		t.Fatalf("unexpected version output: %q", stdout)
	}
	code, stdout, _ = runCmd(t, "help")
	if code != ExitOK {
		t.Fatalf("help exit=%d", code)
	}
	for _, want := range []string{"encrypt2", "recover", "recover-info", "inspect2", "verify2", "recovery-dir"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help output missing %q", want)
		}
	}
}
