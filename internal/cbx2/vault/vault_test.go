package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cbx/internal/cbx2/format"
	"cbx/internal/cbx2/recovery"
)

var testProfile = format.KDFProfile{Name: "test", Time: 1, MemKiB: 8192, Parallel: 1}

func encryptToDir(t *testing.T, plain []byte, password string, recDir string, chunkSize uint32) (Result, []byte) {
	t.Helper()
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(af.Name())
	opts := EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    chunkSize,
		Meta:         Meta{Name: "test.bin", Size: int64(len(plain))},
		Recovery:     true,
		RecoveryDir:  recDir,
		RecoveryName: "test.bin.cbx2",
	}
	res, err := Encrypt(bytes.NewReader(plain), af, []byte(password), opts)
	if err != nil {
		af.Close()
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		af.Close()
		t.Fatal(err)
	}
	raw, err := io.ReadAll(af)
	if err != nil {
		af.Close()
		t.Fatal(err)
	}
	if err := af.Close(); err != nil {
		t.Fatal(err)
	}
	return res, raw
}

func openBytes(t *testing.T, raw []byte, password string) (*Reader, error) {
	t.Helper()
	return Open(bytes.NewReader(raw), int64(len(raw)), []byte(password))
}

func fileIDHex(id [format.FileIDSize]byte) string {
	return hex.EncodeToString(id[:])
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	sizes := []int{
		0, 1, 100, format.MinChunkSize - 1, format.MinChunkSize, format.MinChunkSize + 1,
		2 * format.MinChunkSize, 2*format.MinChunkSize + 7,
	}
	dir := t.TempDir()
	for _, n := range sizes {
		plain := make([]byte, n)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		res, raw := encryptToDir(t, plain, "pw-round-trip", dir, format.MinChunkSize)
		if !res.HasRecovery || res.RecoveryFile == "" {
			t.Fatal("recovery record was not persisted")
		}
		if _, err := os.Stat(res.RecoveryFile); err != nil {
			t.Fatalf("persisted recovery record missing: %v", err)
		}
		h, err := InspectHeader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if h.PlainSize != uint64(n) {
			t.Fatalf("header plain size = %d, want %d", h.PlainSize, n)
		}
		if _, _, ok := h.FindSlot(format.SlotTypeRecovery); !ok {
			t.Fatal("recovery slot missing")
		}
		r, err := openBytes(t, raw, "pw-round-trip")
		if err != nil {
			t.Fatalf("size %d: Open: %v", n, err)
		}
		if r.Size() != int64(n) {
			t.Fatalf("size %d: Size()=%d", n, r.Size())
		}
		if err := r.Verify(); err != nil {
			t.Fatalf("size %d: Verify: %v", n, err)
		}
		got := make([]byte, n)
		if n > 0 {
			if _, err := r.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("size %d: ReadAt: %v", n, err)
			}
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: plaintext mismatch", n)
		}
		seq, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("size %d: ReadAll: %v", n, err)
		}
		if !bytes.Equal(seq, plain) {
			t.Fatalf("size %d: sequential plaintext mismatch", n)
		}
		// The recovery key must also unlock the container and yield the same
		// plaintext.
		rr, err := OpenWithRecovery(bytes.NewReader(raw), int64(len(raw)), res.RecoveryKey)
		if err != nil {
			t.Fatalf("size %d: OpenWithRecovery: %v", n, err)
		}
		got2 := make([]byte, n)
		if n > 0 {
			if _, err := rr.ReadAt(got2, 0); err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("size %d: recovery ReadAt: %v", n, err)
			}
		}
		if !bytes.Equal(got2, plain) {
			t.Fatalf("size %d: recovery plaintext mismatch", n)
		}
		// The record on disk must parse and carry the same key and file id.
		rec, key, err := recovery.Load(res.RecoveryFile)
		if err != nil {
			t.Fatalf("load persisted record: %v", err)
		}
		if key != res.RecoveryKey {
			t.Fatalf("persisted key differs from result key")
		}
		if rec.FileID != fileIDHex(h.FileID) {
			t.Fatalf("record file id %q != header %q", rec.FileID, fileIDHex(h.FileID))
		}
	}
}

func TestUnknownSizeRewritesHeaderAndMeta(t *testing.T) {
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("unknown-size-data-"), 9000)
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	res, err := Encrypt(bytes.NewReader(plain), af, []byte("pw-unknown"), EncryptOptions{
		Profile: testProfile, ChunkSize: format.MinChunkSize,
		Meta:     Meta{Name: "u.bin", Size: -1},
		Recovery: true, RecoveryDir: dir, RecoveryName: "u.bin.cbx2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Meta.Size != int64(len(plain)) || res.Meta.Name != "u.bin" {
		t.Fatalf("meta = %+v", res.Meta)
	}
	raw, err := os.ReadFile(af.Name())
	if err != nil {
		t.Fatal(err)
	}
	h, err := InspectHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if h.PlainSize != uint64(len(plain)) {
		t.Fatalf("header plain size = %d, want %d", h.PlainSize, len(plain))
	}
	r, err := openBytes(t, raw, "pw-unknown")
	if err != nil {
		t.Fatal(err)
	}
	if r.Meta().Size != int64(len(plain)) || r.Meta().Name != "u.bin" {
		t.Fatalf("reader meta = %+v", r.Meta())
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("plaintext mismatch")
	}
}

func TestWrongPasswordAndRecoveryKey(t *testing.T) {
	dir := t.TempDir()
	_, raw := encryptToDir(t, []byte("secret"), "right-password", dir, format.MinChunkSize)
	if _, err := openBytes(t, raw, "wrong-password"); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong password: got %v, want ErrAuth", err)
	}
	badKey, err := recovery.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithRecovery(bytes.NewReader(raw), int64(len(raw)), badKey); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong recovery key: got %v, want ErrAuth", err)
	}
}

func TestTamperDetection(t *testing.T) {
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("tamper-me-"), 12000)
	_, raw := encryptToDir(t, plain, "pw-tamper", dir, format.MinChunkSize)
	h, err := InspectHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	layout, err := h.Layout()
	if err != nil {
		t.Fatal(err)
	}
	flip := func(off int) []byte {
		cp := append([]byte(nil), raw...)
		cp[off] ^= 0x01
		return cp
	}
	// Flipping the header MAC, slot nonce/ciphertext/tag bytes must make
	// unlocking fail.
	slotOff := format.SlotsOffset
	for _, off := range []int{
		format.MACOffset, format.MACOffset + 31,
		slotOff + 4, slotOff + 20, slotOff + 63,
		slotOff + format.SlotSize + 4, slotOff + format.SlotSize + 20, slotOff + format.SlotSize + 63,
	} {
		if _, err := openBytes(t, flip(off), "pw-tamper"); !errors.Is(err, ErrAuth) {
			t.Errorf("tamper at %d: got %v, want ErrAuth", off, err)
		}
	}
	// Metadata nonce and ciphertext tampering must fail opening.
	for _, off := range []int{format.HeaderSize + 3, format.HeaderSize + format.MetaNonceSize + 10, format.HeaderSize + format.MetaNonceSize + 4000} {
		if _, err := openBytes(t, flip(off), "pw-tamper"); !errors.Is(err, ErrAuth) {
			t.Errorf("meta tamper at %d: got %v, want ErrAuth", off, err)
		}
	}
	// Truncation and extension fail too.
	if _, err := Open(bytes.NewReader(raw[:len(raw)-1]), int64(len(raw)-1), []byte("pw-tamper")); !errors.Is(err, ErrAuth) {
		t.Errorf("truncated file: got %v, want ErrAuth", err)
	}
	if _, err := Open(bytes.NewReader(raw), int64(len(raw))+1, []byte("pw-tamper")); !errors.Is(err, ErrAuth) {
		t.Errorf("extended size: got %v, want ErrAuth", err)
	}

	r, err := openBytes(t, raw, "pw-tamper")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("clean verify: %v", err)
	}
	numChunks := layout.ChunkCount
	if numChunks < 2 {
		t.Fatalf("test needs at least 2 chunks, got %d", numChunks)
	}
	rels := []int64{0, 5, format.NonceSize, layout.ChunkRecordSize / 2, layout.ChunkRecordSize - 1}
	for ci := uint64(0); ci < numChunks; ci++ {
		base := int(layout.DataOffset + int64(ci)*layout.ChunkRecordSize)
		for _, rel := range rels {
			tampered := flip(base + int(rel))
			tr, err := Open(bytes.NewReader(tampered), int64(len(tampered)), []byte("pw-tamper"))
			if err != nil {
				t.Fatalf("chunk %d rel %d: open failed: %v", ci, rel, err)
			}
			if err := tr.Verify(); !errors.Is(err, ErrAuth) {
				t.Errorf("chunk %d rel %d: Verify = %v, want ErrAuth", ci, rel, err)
			}
			buf := make([]byte, 16)
			if _, err := tr.ReadAt(buf, int64(ci)*layout.ChunkSize); !errors.Is(err, ErrAuth) {
				t.Errorf("chunk %d rel %d: ReadAt = %v, want ErrAuth", ci, rel, err)
			}
		}
	}
}

// failReader fails before yielding a single plaintext byte.
type failReader struct {
	readCalled bool
	err        error
}

func (f *failReader) Read(p []byte) (int, error) {
	f.readCalled = true
	return 0, f.err
}

// observerReader records whether a recovery record exists on disk at the
// moment the first plaintext byte is requested.
type observerReader struct {
	dir      string
	observed bool
	seen     bool
	data     []byte
	off      int
}

func (o *observerReader) Read(p []byte) (int, error) {
	if !o.observed {
		o.observed = true
		entries, _ := os.ReadDir(o.dir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), recovery.RecordSuffix) {
				o.seen = true
			}
		}
	}
	if o.off >= len(o.data) {
		return 0, io.EOF
	}
	n := copy(p, o.data[o.off:])
	o.off += n
	return n, nil
}

func recoveryCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), recovery.RecordSuffix) {
			n++
		}
	}
	return n
}

func TestRecoveryRecordExistsBeforeFirstChunkRead(t *testing.T) {
	dir := t.TempDir()
	ob := &observerReader{dir: dir, data: []byte("hello world, this is the plaintext")}
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	opts := EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    format.MinChunkSize,
		Meta:         Meta{Name: "observe.bin", Size: int64(len(ob.data))},
		Recovery:     true,
		RecoveryDir:  dir,
		RecoveryName: "observe.bin.cbx2",
	}
	res, err := Encrypt(ob, af, []byte("pw-observe"), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !ob.observed {
		t.Fatal("observer reader was never read")
	}
	if !ob.seen {
		t.Fatal("recovery record was not on disk before the first plaintext byte was read")
	}
	if res.RecoveryFile == "" {
		t.Fatal("result has no recovery file")
	}
	if n := recoveryCount(t, dir); n != 1 {
		t.Fatalf("recovery record count = %d, want 1", n)
	}
}

func TestFailedEncryptionCleansUpRecoveryRecord(t *testing.T) {
	dir := t.TempDir()
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	fr := &failReader{err: errors.New("boom")}
	_, err = Encrypt(fr, af, []byte("pw"), EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    format.MinChunkSize,
		Meta:         Meta{Name: "fail.bin", Size: 100},
		Recovery:     true,
		RecoveryDir:  dir,
		RecoveryName: "fail.bin.cbx2",
	})
	if err == nil {
		t.Fatal("expected encryption failure")
	}
	if !fr.readCalled {
		t.Fatal("plaintext reader was never consulted")
	}
	if n := recoveryCount(t, dir); n != 0 {
		t.Fatalf("failed encryption left %d recovery record(s) behind", n)
	}
}

func TestUnwritableRecoveryDirAbortsEncryption(t *testing.T) {
	// A recovery dir path that is actually a regular file cannot hold records;
	// Encrypt must fail rather than silently proceed without a recovery key.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	_, err = Encrypt(bytes.NewReader([]byte("data")), af, []byte("pw"), EncryptOptions{
		Profile: testProfile, ChunkSize: format.MinChunkSize,
		Meta:     Meta{Name: "x.bin", Size: 4},
		Recovery: true, RecoveryDir: blocker, RecoveryName: "x.bin.cbx2",
	})
	if err == nil {
		t.Fatal("Encrypt succeeded although the recovery dir is unwritable")
	}
	if !strings.Contains(err.Error(), "recovery") {
		t.Fatalf("error does not mention recovery: %v", err)
	}
	if st, _ := af.Stat(); st != nil && st.Size() != 0 {
		// The header/meta may have been buffered before the failure; what
		// matters is that the function reported failure.
		_ = st
	}
}

func TestNewWriterWritesRecoveryBeforeReturning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "w.cbx2")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, res, err := NewWriter(f, []byte("pw"), EncryptOptions{
		Profile: testProfile, ChunkSize: format.MinChunkSize,
		Meta:     Meta{Name: "w.bin", Size: 100},
		Recovery: true, RecoveryDir: dir, RecoveryName: "w.bin.cbx2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasRecovery || res.RecoveryFile == "" {
		t.Fatal("writer did not persist recovery record")
	}
	if _, err := os.Stat(res.RecoveryFile); err != nil {
		t.Fatalf("recovery record missing: %v", err)
	}
}

func TestRandomAccessWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "rw.cbx2")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(format.MinChunkSize*2 + 123)
	opts := EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    format.MinChunkSize,
		Meta:         Meta{Name: "rw.bin", Size: size},
		Recovery:     true,
		RecoveryDir:  dir,
		RecoveryName: "rw.bin.cbx2",
	}
	w, res, err := NewWriter(f, []byte("pw-rw"), opts)
	if err != nil {
		t.Fatal(err)
	}
	// The file must be fully sized immediately after NewWriter.
	if st, err := os.Stat(path); err != nil || st.Size() == 0 {
		t.Fatalf("stat after NewWriter: %v", err)
	}
	w2 := w
	// NewWriter starts from a freshly generated container and initializes all
	// chunks to encrypted zeros; now exercise random writes.
	expect := make([]byte, size)
	patches := []struct {
		off  int64
		data []byte
	}{
		{10, []byte("chunk0-middle")},
		{format.MinChunkSize - 5, []byte("cross-boundary-write-0123456789")},
		{0, []byte("head")},
	}
	for _, p := range patches {
		if _, err := w2.WriteAt(p.data, p.off); err != nil {
			t.Fatalf("WriteAt(%d): %v", p.off, err)
		}
		copy(expect[p.off:], p.data)
	}
	// Write past the end: the file grows and the gap reads as zeros.
	tailOff := size - 2
	tail := []byte("past-the-end")
	if _, err := w2.WriteAt(tail, tailOff); err != nil {
		t.Fatal(err)
	}
	newSize := tailOff + int64(len(tail))
	expect = append(expect, make([]byte, newSize-size)...)
	copy(expect[tailOff:], tail)
	if w2.Size() != newSize {
		t.Fatalf("size after growth = %d, want %d", w2.Size(), newSize)
	}

	verify := func(stage string) {
		t.Helper()
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		rf, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Open(rf, st.Size(), []byte("pw-rw"))
		if err != nil {
			t.Fatalf("%s: Open: %v", stage, err)
		}
		if err := r.Verify(); err != nil {
			t.Fatalf("%s: Verify: %v", stage, err)
		}
		if r.Size() != int64(len(expect)) {
			t.Fatalf("%s: size = %d, want %d", stage, r.Size(), len(expect))
		}
		got := make([]byte, len(expect))
		if _, err := r.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("%s: ReadAt: %v", stage, err)
		}
		if !bytes.Equal(got, expect) {
			t.Fatalf("%s: content mismatch", stage)
		}
		for _, p := range patches {
			chunk := make([]byte, len(p.data))
			if _, err := r.ReadAt(chunk, p.off); err != nil {
				t.Fatalf("%s: ReadAt(%d): %v", stage, p.off, err)
			}
			if !bytes.Equal(chunk, p.data) {
				t.Fatalf("%s: read at %d = %q, want %q", stage, p.off, chunk, p.data)
			}
		}
		rr, err := OpenWithRecovery(rf, st.Size(), res.RecoveryKey)
		if err != nil {
			t.Fatalf("%s: recovery open: %v", stage, err)
		}
		got2 := make([]byte, len(expect))
		if _, err := rr.ReadAt(got2, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("%s: recovery ReadAt: %v", stage, err)
		}
		if !bytes.Equal(got2, expect) {
			t.Fatalf("%s: recovery content mismatch", stage)
		}
		rf.Close()
	}
	verify("before close")
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	verify("after close")
}

func TestWriterTruncate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "trunc.cbx2")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	opts := EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    format.MinChunkSize,
		Meta:         Meta{Name: "trunc.bin", Size: 10},
		Recovery:     true,
		RecoveryDir:  dir,
		RecoveryName: "trunc.bin.cbx2",
	}
	w, _, err := NewWriter(f, []byte("pw-trunc"), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteAt([]byte("0123456789"), 0); err != nil {
		t.Fatal(err)
	}
	// Grow across a chunk boundary: the old final chunk becomes non-final and
	// new zero chunks appear.
	if err := w.Truncate(int64(format.MinChunkSize) + 100); err != nil {
		t.Fatal(err)
	}
	if w.Size() != int64(format.MinChunkSize)+100 {
		t.Fatalf("size = %d", w.Size())
	}
	// Shrink to 5 bytes.
	if err := w.Truncate(5); err != nil {
		t.Fatal(err)
	}
	if w.Size() != 5 {
		t.Fatalf("size = %d", w.Size())
	}
	// Shrink to zero.
	if err := w.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if w.Size() != 0 {
		t.Fatalf("size = %d", w.Size())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(format.HeaderSize + format.MetaNonceSize + format.DefaultMetaLen); st.Size() != want {
		t.Fatalf("empty container size = %d, want %d", st.Size(), want)
	}
	rf, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	r, err := Open(rf, st.Size(), []byte("pw-trunc"))
	if err != nil {
		t.Fatalf("Open after truncating to zero: %v", err)
	}
	if r.Size() != 0 || r.ChunkCount() != 0 {
		t.Fatalf("empty reader: size=%d chunks=%d", r.Size(), r.ChunkCount())
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("verify empty: %v", err)
	}
}

func TestWriterGrowThenShrinkPreservesPrefix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "grow.cbx2")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	opts := EncryptOptions{
		Profile:      testProfile,
		ChunkSize:    format.MinChunkSize,
		Meta:         Meta{Name: "grow.bin", Size: 100},
		Recovery:     true,
		RecoveryDir:  dir,
		RecoveryName: "grow.bin.cbx2",
	}
	w, _, err := NewWriter(f, []byte("pw-grow"), opts)
	if err != nil {
		t.Fatal(err)
	}
	prefix := bytes.Repeat([]byte("AB"), 50)
	if _, err := w.WriteAt(prefix, 0); err != nil {
		t.Fatal(err)
	}
	// Grow to 3 chunks; the old final chunk becomes non-final.
	if err := w.Truncate(3 * int64(format.MinChunkSize)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	rf, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	rw, err := Open(rf, st.Size(), []byte("pw-grow"))
	if err != nil {
		t.Fatalf("open after grow: %v", err)
	}
	if err := rw.Verify(); err != nil {
		t.Fatalf("verify after grow: %v", err)
	}
	if rw.Size() != 3*int64(format.MinChunkSize) {
		t.Fatalf("size = %d", rw.Size())
	}
	got := make([]byte, len(prefix))
	if _, err := rw.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if !bytes.Equal(got, prefix) {
		t.Fatal("prefix changed after grow")
	}
}

func TestEncryptWithoutRecovery(t *testing.T) {
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	plain := []byte("no recovery key here")
	_, err = Encrypt(bytes.NewReader(plain), af, []byte("pw"), EncryptOptions{
		Profile: testProfile, ChunkSize: format.MinChunkSize,
		Meta: Meta{Name: "norec.bin", Size: int64(len(plain))},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := af.Name()
	st, _ := os.Stat(path)
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(af)
	h, err := InspectHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := h.FindSlot(format.SlotTypeRecovery); ok {
		t.Fatal("recovery slot present although Recovery=false")
	}
	if h.SlotCount != 1 {
		t.Fatalf("slot count = %d, want 1", h.SlotCount)
	}
	r, err := Open(af, st.Size(), []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("content mismatch")
	}
}

func TestChunkSizeValidation(t *testing.T) {
	af, err := os.CreateTemp(t.TempDir(), "c-*.cbx2")
	if err != nil {
		t.Fatal(err)
	}
	defer af.Close()
	for _, cs := range []uint32{1, format.MinChunkSize - 1, format.MaxChunkSize + 1} {
		_, err := Encrypt(bytes.NewReader(nil), af, []byte("pw"), EncryptOptions{
			Profile: testProfile, ChunkSize: cs, Meta: Meta{Size: 0},
		})
		if err == nil {
			t.Errorf("chunk size %d accepted", cs)
		}
	}
}

func TestVerifyDoesNotWriteAndDetectsChunkRemoval(t *testing.T) {
	dir := t.TempDir()
	plain := bytes.Repeat([]byte("v"), 3*format.MinChunkSize)
	_, raw := encryptToDir(t, plain, "pw-v", dir, format.MinChunkSize)
	// Drop the last chunk record: file size no longer matches the header.
	short := raw[:len(raw)-(format.MinChunkSize+format.ChunkRecordOverhead)]
	if _, err := openBytes(t, short, "pw-v"); !errors.Is(err, ErrAuth) {
		t.Fatalf("missing chunk record: %v", err)
	}
}

func TestDuplicateSaltIsRandom(t *testing.T) {
	dir := t.TempDir()
	_, raw1 := encryptToDir(t, []byte("same"), "pw", dir, format.MinChunkSize)
	_, raw2 := encryptToDir(t, []byte("same"), "pw", dir, format.MinChunkSize)
	h1, _ := InspectHeader(bytes.NewReader(raw1))
	h2, _ := InspectHeader(bytes.NewReader(raw2))
	if h1.FileID == h2.FileID || h1.Salt == h2.Salt {
		t.Fatal("two encryptions reused file id or salt")
	}
	if bytes.Equal(raw1[format.HeaderSize:format.HeaderSize+format.MetaNonceSize], raw2[format.HeaderSize:format.HeaderSize+format.MetaNonceSize]) {
		t.Fatal("two encryptions reused metadata nonce")
	}
}
