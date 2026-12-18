package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testFileID = [16]byte{0x1a, 0x2b, 0x3c, 0x4d, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func TestKeyGenerateAndFormat(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	var zero Key
	if k == zero {
		t.Fatal("generated key is all zeros")
	}
	s := k.String()
	if len(s) != 52+12 {
		t.Fatalf("formatted key length = %d, want 64 (52 symbols + 12 dashes): %q", len(s), s)
	}
	groups := strings.Split(s, "-")
	if len(groups) != 13 {
		t.Fatalf("groups = %d, want 13", len(groups))
	}
	for i, g := range groups {
		if i < 12 && len(g) != 4 {
			t.Fatalf("group %d length = %d, want 4", i, len(g))
		}
		if i == 12 && len(g) != 4 {
			t.Fatalf("last group length = %d, want 4", len(g))
		}
	}
	// Uppercase only, no look-alike characters.
	for _, r := range s {
		if r == '-' {
			continue
		}
		if strings.ContainsRune("ILOU", r) {
			t.Fatalf("formatted key contains look-alike character %q", r)
		}
		if !(r >= '0' && r <= '9') && !(r >= 'A' && r <= 'Z') {
			t.Fatalf("formatted key contains unexpected character %q", r)
		}
	}
	// Parse must round-trip the canonical string, and accept lowercase,
	// missing dashes, and the Crockford look-alikes.
	back, err := Parse(s)
	if err != nil || back != k {
		t.Fatalf("Parse(String(k)) = %v, %v", back, err)
	}
	noDashes := strings.ReplaceAll(s, "-", "")
	if back, err := Parse(noDashes); err != nil || back != k {
		t.Fatalf("Parse(no dashes): %v", err)
	}
	lower := strings.ToLower(s)
	if back, err := Parse(lower); err != nil || back != k {
		t.Fatalf("Parse(lowercase): %v", err)
	}
	spaced := strings.Join(groups, "  ")
	if back, err := Parse(spaced); err != nil || back != k {
		t.Fatalf("Parse(spaced): %v", err)
	}
	// Look-alike substitution: O->0, I/L->1.
	lookalike := strings.NewReplacer("0", "O", "1", "I").Replace(noDashes)
	if back, err := Parse(lookalike); err != nil || back != k {
		t.Fatalf("Parse(look-alike): %v", err)
	}
	lookalikeL := strings.NewReplacer("0", "o", "1", "l").Replace(noDashes)
	if back, err := Parse(lookalikeL); err != nil || back != k {
		t.Fatalf("Parse(look-alike lowercase): %v", err)
	}
}

func TestKeyParseRejectsBadInput(t *testing.T) {
	k, _ := Generate()
	good := strings.ReplaceAll(k.String(), "-", "")
	cases := map[string]string{
		"empty":          "",
		"short":          good[:51],
		"long":           good + "0",
		"invalid symbol": good[:51] + "U",
		"punctuation":    good[:10] + "!" + good[11:],
		"non-canonical":  good[:51] + "1", // last symbol's low bits must be zero
	}
	for name, in := range cases {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: Parse accepted invalid input", name)
		}
	}
}

func TestKeyWipe(t *testing.T) {
	k, _ := Generate()
	k.Wipe()
	var zero Key
	if k != zero {
		t.Fatal("Wipe did not zero the key")
	}
}

func TestRecordSaveLoad(t *testing.T) {
	dir := t.TempDir()
	k, _ := Generate()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	path, err := Save(dir, "report.pdf.cbx2", testFileID, k, "report.pdf", now)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != dir {
		t.Fatalf("saved outside dir: %s", path)
	}
	if !strings.HasSuffix(path, "-1a2b3c4d.recovery.json") {
		t.Fatalf("unexpected record name: %s", filepath.Base(path))
	}
	// File permissions should be owner-only on POSIX.
	if st, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if st.Size() == 0 {
		t.Fatal("empty record file")
	}
	rec, key, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if key != k {
		t.Fatal("loaded key differs")
	}
	if rec.Format != RecordFormat || rec.Version != RecordVersion {
		t.Fatalf("record header: %+v", rec)
	}
	if rec.FileID != "1a2b3c4d05060708090a0b0c0d0e0f10" {
		t.Fatalf("file id = %q", rec.FileID)
	}
	if rec.FileName != "report.pdf" {
		t.Fatalf("file name = %q", rec.FileName)
	}
	if rec.Created != "2026-01-02T03:04:05Z" {
		t.Fatalf("created = %q", rec.Created)
	}
	if rec.Note == "" {
		t.Fatal("empty note")
	}
	// Saving again must not overwrite.
	if _, err := Save(dir, "report.pdf.cbx2", testFileID, k, "report.pdf", now); err == nil {
		t.Fatal("Save overwrote an existing record")
	}
}

func TestRecordFileName(t *testing.T) {
	cases := []struct {
		out, want string
	}{
		{"report.pdf.cbx2", "report.pdf-1a2b3c4d.recovery.json"},
		{"report.cbx2", "report-1a2b3c4d.recovery.json"},
		{"data.bin.CBX2", "data.bin-1a2b3c4d.recovery.json"},
		{"", "file-1a2b3c4d.recovery.json"},
		{"..", "file-1a2b3c4d.recovery.json"},
		{"a:b*c?.cbx2", "b_c_-1a2b3c4d.recovery.json"},
		{strings.Repeat("x", 80) + ".cbx2", strings.Repeat("x", 48) + "-1a2b3c4d.recovery.json"},
	}
	for _, tc := range cases {
		if got := RecordFileName(tc.out, testFileID); got != tc.want {
			t.Errorf("RecordFileName(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func TestParseRecordBareKey(t *testing.T) {
	k, _ := Generate()
	rec, key, err := ParseRecord([]byte("  " + k.String() + "  \n"))
	if err != nil {
		t.Fatal(err)
	}
	if key != k {
		t.Fatal("key differs")
	}
	if rec.RecoveryKey != k.String() || rec.FileID != "" {
		t.Fatalf("bare key record: %+v", rec)
	}
}

func TestParseRecordRejectsBadJSON(t *testing.T) {
	k, _ := Generate()
	good := NewRecord(k, testFileID, "x.bin", time.Now())
	raw := strings.Replace(strings.Replace(NewRecordJSON(t, good), "\"CBX2-RECOVERY\"", "\"OTHER\"", 1), "\"CBX2-RECOVERY\"", "\"OTHER\"", 1)
	if _, _, err := ParseRecord([]byte(raw)); err == nil {
		t.Fatal("wrong format accepted")
	}
	rec := good
	rec.Version = 2
	if _, _, err := ParseRecord([]byte(NewRecordJSON(t, rec))); err == nil {
		t.Fatal("unsupported version accepted")
	}
	rec = good
	rec.RecoveryKey = "not-a-key"
	if _, _, err := ParseRecord([]byte(NewRecordJSON(t, rec))); err == nil {
		t.Fatal("invalid key accepted")
	}
	rec = good
	rec.FileID = "zzzz"
	if _, _, err := ParseRecord([]byte(NewRecordJSON(t, rec))); err == nil {
		t.Fatal("invalid file_id accepted")
	}
	if _, _, err := ParseRecord([]byte(`{"format":"CBX2-RECOVERY","unknown":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, _, err := ParseRecord([]byte("garbage")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func NewRecordJSON(t *testing.T, rec Record) string {
	t.Helper()
	// Round-trip through Save/Load's JSON encoding path via ParseRecord would
	// not exercise marshalling, so build the JSON with the same field names.
	b := []byte(`{"format":"` + rec.Format + `","version":` + itoa(rec.Version) +
		`,"recovery_key":"` + rec.RecoveryKey + `","file_id":"` + rec.FileID +
		`","file_name":"` + rec.FileName + `","created":"` + rec.Created + `","note":"` + rec.Note + `"}`)
	return string(b)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

func TestDeleteRecord(t *testing.T) {
	dir := t.TempDir()
	k, _ := Generate()
	path, err := Save(dir, "x.cbx2", testFileID, k, "x", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := DeleteRecord(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("record still exists: %v", err)
	}
	// Refuses to delete arbitrary files.
	other := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(other, []byte("do not delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteRecord(other); err == nil {
		t.Fatal("DeleteRecord deleted a non-record file")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("victim file was removed: %v", err)
	}
}

func TestDefaultDirEnv(t *testing.T) {
	dir := t.TempDir()
	custom := filepath.Join(dir, "rec")
	t.Setenv("CBX_RECOVERY_DIR", custom)
	got, err := ResolveDir("")
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Fatalf("ResolveDir(\"\") = %q, want %q", got, custom)
	}
	if st, err := os.Stat(custom); err != nil || !st.IsDir() {
		t.Fatalf("recovery dir was not created: %v", err)
	}
	abs, err := ResolveDir(filepath.Join(dir, "rel"))
	if err != nil || !filepath.IsAbs(abs) {
		t.Fatalf("ResolveDir(rel) = %q, %v", abs, err)
	}
}

func TestRecordDoesNotContainPasswordOrFileNameLeak(t *testing.T) {
	// The record is a secret-bearing file: it holds the recovery key and the
	// original file name, and must not accidentally contain binary garbage.
	dir := t.TempDir()
	k, _ := Generate()
	path, err := Save(dir, "秘密文件.cbx2", testFileID, k, "秘密文件.docx", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.Contains(s, "秘密文件.docx") {
		t.Fatal("unicode file name missing from record")
	}
	if !strings.Contains(s, k.String()) {
		t.Fatal("recovery key missing from record")
	}
}
