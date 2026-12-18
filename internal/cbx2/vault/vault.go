// Package vault implements the CBX2 file format: per-file data keys wrapped
// by a password slot and (optionally) a recovery-key slot, AES-256-GCM
// authenticated chunks at fixed stride for O(1) random access, and a
// synchronous on-disk recovery record.
package vault

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	"cbx/internal/cbx2/format"
	"cbx/internal/cbx2/recovery"
)

// ErrAuth is returned whenever authentication fails: wrong password, wrong
// recovery key, tampered or truncated file. It deliberately does not
// distinguish between those causes.
var ErrAuth = errors.New("incorrect password or recovery key, or corrupted file")

const (
	infoDataKey   = "CBX2 data"
	infoMetaKey   = "CBX2 meta"
	infoHeaderKey = "CBX2 header"

	infoSlotPassword = "CBX2 slot password"
	infoSlotRecovery = "CBX2 slot recovery"

	domainSlot  = "CBX2 slot"
	domainMeta  = "CBX2 meta"
	domainChunk = "CBX2 chunk"
)

// Meta is the authenticated metadata stored in the container.
type Meta struct {
	V     int    `json:"v"`
	Name  string `json:"name,omitempty"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime,omitempty"`
}

// EncryptOptions configures Encrypt and NewWriter.
type EncryptOptions struct {
	Profile   format.KDFProfile
	ChunkSize uint32 // 0 means format.DefaultChunkSz
	Meta      Meta   // V is forced; Size < 0 means "unknown" for Encrypt
	// Recovery, when true, adds a recovery-key slot and synchronously writes
	// the recovery record to RecoveryDir before any plaintext is encrypted.
	Recovery    bool
	RecoveryDir string // "" -> recovery.DefaultDir()
	// RecoveryName is the base name used for the recovery record file;
	// defaults to Meta.Name.
	RecoveryName string
	Progress     func(done, total int64)
}

// Result describes a completed encryption, including where the recovery key
// was persisted. Call Wipe when the recovery key is no longer needed.
type Result struct {
	Meta         Meta
	Header       *format.Header
	HasRecovery  bool
	RecoveryKey  recovery.Key
	RecoveryDir  string
	RecoveryFile string
}

// Wipe zeroes the recovery key held in the result.
func (r *Result) Wipe() { r.RecoveryKey.Wipe() }

// randReader is a test seam for deterministic known-answer tests. Production
// code always reads from crypto/rand.Reader.
var randReader io.Reader = rand.Reader

func randomBytes(b []byte) error {
	_, err := io.ReadFull(randReader, b)
	return err
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func hkdf32(ikm, salt []byte, info string) ([format.KeySize]byte, error) {
	var out [format.KeySize]byte
	k, err := hkdf.Key(sha256.New, ikm, salt, info, format.KeySize)
	if err != nil {
		return out, err
	}
	defer wipe(k)
	copy(out[:], k)
	return out, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// Go's NewGCM uses standard 12-byte nonces and 16-byte tags, matching the
	// CBX2 format constants.
	return cipher.NewGCM(block)
}

func chunkAAD(fileID [format.FileIDSize]byte, index uint64, final bool) [35]byte {
	var aad [35]byte
	copy(aad[0:10], domainChunk)
	copy(aad[10:26], fileID[:])
	binary.LittleEndian.PutUint64(aad[26:34], index)
	if final {
		aad[34] = 1
	}
	return aad
}

func metaAAD(fileID [format.FileIDSize]byte) [25]byte {
	var aad [25]byte
	copy(aad[0:9], domainMeta)
	copy(aad[9:25], fileID[:])
	return aad
}

func wrapAAD(fileID [format.FileIDSize]byte, typ byte) [26]byte {
	var aad [26]byte
	copy(aad[0:9], domainSlot)
	copy(aad[9:25], fileID[:])
	aad[25] = typ
	return aad
}

// container holds the freshly generated secret state shared by Encrypt and
// NewWriter while a container is being created.
type container struct {
	h           *format.Header
	dek         [format.KeySize]byte
	enc         cipher.AEAD
	metaAEAD    cipher.AEAD
	headerKey   [format.KeySize]byte
	recoveryKey recovery.Key
	hasRecovery bool
}

func (c *container) wipe() {
	wipe(c.dek[:])
	wipe(c.recoveryKey[:])
	wipe(c.headerKey[:])
}

// passwordKEK derives the key-encryption key protecting a password slot.
func passwordKEK(password, salt []byte, t uint32, mKiB uint32, p uint8) ([]byte, error) {
	master := argon2.IDKey(password, salt, t, mKiB, p, format.KeySize)
	defer wipe(master)
	key, err := hkdf.Key(sha256.New, master, salt, infoSlotPassword, format.KeySize)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// recoveryKEK derives the key-encryption key protecting a recovery slot
// directly from the 256-bit random recovery key.
func recoveryKEK(key []byte, fileID [format.FileIDSize]byte) ([]byte, error) {
	key2, err := hkdf.Key(sha256.New, key, fileID[:], infoSlotRecovery, format.KeySize)
	if err != nil {
		return nil, err
	}
	return key2, nil
}

func makeSlot(kek []byte, fileID [format.FileIDSize]byte, typ byte, dek []byte) (format.Slot, error) {
	var s format.Slot
	s.Type = typ
	if err := randomBytes(s.WrapNonce[:]); err != nil {
		return s, err
	}
	gcm, err := newGCM(kek)
	if err != nil {
		return s, err
	}
	aad := wrapAAD(fileID, typ)
	sealed := gcm.Seal(nil, s.WrapNonce[:], dek, aad[:])
	if len(sealed) != format.WrappedDEKSize {
		return s, errors.New("unexpected wrapped key size")
	}
	copy(s.WrappedDEK[:], sealed)
	return s, nil
}

func newContainer(password []byte, chunkSize uint32, profile format.KDFProfile, wantRecovery bool) (*container, error) {
	if profile.Time == 0 && profile.MemKiB == 0 && profile.Parallel == 0 {
		profile = format.Standard
	}
	if profile.Time < format.MinArgonTime || profile.Time > format.MaxArgonTime ||
		profile.MemKiB < format.MinArgonMem || profile.MemKiB > format.MaxArgonMem ||
		profile.Parallel < format.MinArgonParallelism || profile.Parallel > format.MaxArgonParallelism {
		return nil, errors.New("invalid KDF profile")
	}
	if chunkSize == 0 {
		chunkSize = format.DefaultChunkSz
	}
	if chunkSize < format.MinChunkSize || chunkSize > format.MaxChunkSize {
		return nil, fmt.Errorf("chunk size %d out of range", chunkSize)
	}
	h, err := format.New(profile, chunkSize, format.DefaultMetaLen)
	if err != nil {
		return nil, err
	}
	c := &container{h: h}
	if err := randomBytes(h.FileID[:]); err != nil {
		return nil, err
	}
	if err := randomBytes(h.Salt[:]); err != nil {
		return nil, err
	}
	if err := randomBytes(c.dek[:]); err != nil {
		return nil, err
	}
	if wantRecovery {
		if err := randomBytes(c.recoveryKey[:]); err != nil {
			return nil, err
		}
		c.hasRecovery = true
	}

	// Password slot first, so slot 0 is always the password slot.
	kek, err := passwordKEK(password, h.Salt[:], h.ArgonTime, h.ArgonMem, h.ArgonPar)
	if err != nil {
		return nil, err
	}
	slot, err := makeSlot(kek, h.FileID, format.SlotTypePassword, c.dek[:])
	wipe(kek)
	if err != nil {
		return nil, err
	}
	h.Slots[0] = slot
	h.SlotCount = 1

	if wantRecovery {
		rkek, err := recoveryKEK(c.recoveryKey[:], h.FileID)
		if err != nil {
			return nil, err
		}
		rslot, err := makeSlot(rkek, h.FileID, format.SlotTypeRecovery, c.dek[:])
		wipe(rkek)
		if err != nil {
			return nil, err
		}
		h.Slots[1] = rslot
		h.SlotCount = 2
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}

	encKey, err := hkdf32(c.dek[:], h.FileID[:], infoDataKey)
	if err != nil {
		return nil, err
	}
	metaKey, err := hkdf32(c.dek[:], h.FileID[:], infoMetaKey)
	if err != nil {
		return nil, err
	}
	headerKey, err := hkdf32(c.dek[:], h.FileID[:], infoHeaderKey)
	if err != nil {
		return nil, err
	}
	c.headerKey = headerKey
	enc, err := newGCM(encKey[:])
	wipe(encKey[:])
	if err != nil {
		return nil, err
	}
	metaAEAD, err := newGCM(metaKey[:])
	wipe(metaKey[:])
	if err != nil {
		return nil, err
	}
	c.enc = enc
	c.metaAEAD = metaAEAD
	return c, nil
}

// sealMeta JSON-encodes meta, pads it to format.DefaultMetaPlainLen with
// spaces, and seals it under the metadata key. The ciphertext is always
// format.DefaultMetaLen bytes.
func (c *container) sealMeta(meta Meta) ([format.MetaNonceSize]byte, []byte, error) {
	var nonce [format.MetaNonceSize]byte
	meta.V = format.Version
	raw, err := json.Marshal(meta)
	if err != nil {
		return nonce, nil, err
	}
	if len(raw) > format.DefaultMetaPlainLen {
		return nonce, nil, fmt.Errorf("metadata too large (%d bytes)", len(raw))
	}
	padded := make([]byte, format.DefaultMetaPlainLen)
	copy(padded, raw)
	for i := len(raw); i < len(padded); i++ {
		padded[i] = ' '
	}
	if err := randomBytes(nonce[:]); err != nil {
		return nonce, nil, err
	}
	aad := metaAAD(c.h.FileID)
	ct := c.metaAEAD.Seal(nil, nonce[:], padded, aad[:])
	return nonce, ct, nil
}

// sealHeader fixes PlainSize, MetaLen and the header MAC, and returns the
// encoded 360-byte header.
func (c *container) sealHeader(plainSize uint64, metaLen int) ([format.HeaderSize]byte, error) {
	var out [format.HeaderSize]byte
	c.h.PlainSize = plainSize
	c.h.MetaLen = uint32(metaLen)
	if err := c.h.Validate(); err != nil {
		return out, err
	}
	unsigned := c.h.EncodeUnsigned()
	mac := hmac.New(sha256.New, c.headerKey[:])
	mac.Write(unsigned[:])
	copy(c.h.MAC[:], mac.Sum(nil))
	return c.h.Encode(), nil
}

func (c *container) saveRecovery(opts EncryptOptions, meta Meta) (string, error) {
	name := opts.RecoveryName
	if name == "" {
		name = meta.Name
	}
	if name == "" {
		name = "file"
	}
	return recovery.Save(opts.RecoveryDir, name, c.h.FileID, c.recoveryKey, meta.Name, time.Now())
}

func chunksFor(size int64, chunkSize int64) uint64 {
	if size <= 0 {
		return 0
	}
	return uint64((size + chunkSize - 1) / chunkSize)
}

// Encrypt writes r to ws as a CBX2 container. ws must be seekable because the
// header and metadata are rewritten if the stream length differs from
// opts.Meta.Size. When opts.Recovery is set, the recovery record is written
// and fsynced to disk before the first data chunk is produced; if that write
// fails, encryption aborts with an error.
func Encrypt(r io.Reader, ws io.WriteSeeker, password []byte, opts EncryptOptions) (res Result, err error) {
	c, err := newContainer(password, opts.ChunkSize, opts.Profile, opts.Recovery)
	if err != nil {
		return res, err
	}
	defer c.wipe()

	meta := opts.Meta
	meta.V = format.Version
	guess := meta.Size
	if guess < 0 {
		guess = 0
	}
	meta.Size = guess

	metaNonce, metaCt, err := c.sealMeta(meta)
	if err != nil {
		return res, err
	}
	if len(metaCt) != format.DefaultMetaLen {
		return res, errors.New("internal error: unexpected metadata length")
	}
	hdr, err := c.sealHeader(uint64(guess), len(metaCt))
	if err != nil {
		return res, err
	}

	bw := bufio.NewWriterSize(ws, 256<<10)
	if _, err := bw.Write(hdr[:]); err != nil {
		return res, err
	}
	if _, err := bw.Write(metaNonce[:]); err != nil {
		return res, err
	}
	if _, err := bw.Write(metaCt); err != nil {
		return res, err
	}
	if err := bw.Flush(); err != nil {
		return res, err
	}

	if c.hasRecovery {
		rf, err := c.saveRecovery(opts, meta)
		if err != nil {
			return res, fmt.Errorf("cannot persist recovery key: %w", err)
		}
		res.HasRecovery = true
		res.RecoveryKey = c.recoveryKey
		res.RecoveryFile = rf
		res.RecoveryDir = filepath.Dir(rf)
	}
	// If encryption fails after the recovery record was persisted, remove the
	// record again: a recovery key for a file that was never produced has no
	// value and would only accumulate in the recovery directory.
	defer func() {
		if err != nil && res.RecoveryFile != "" {
			_ = recovery.DeleteRecord(res.RecoveryFile)
			res.RecoveryFile = ""
			res.RecoveryDir = ""
			res.RecoveryKey.Wipe()
			res.HasRecovery = false
		}
	}()

	chunkSize := int64(c.h.ChunkSize)
	plain := make([]byte, chunkSize)
	record := make([]byte, chunkSize+format.ChunkRecordOverhead)
	br := bufio.NewReaderSize(r, 64<<10)

	var index uint64
	var done int64
	total := guess
	if opts.Progress != nil {
		opts.Progress(0, total)
	}

	for {
		n, rerr := io.ReadFull(br, plain)
		var final bool
		switch rerr {
		case nil:
			_, perr := br.Peek(1)
			if perr == io.EOF {
				final = true
			} else if perr != nil {
				return res, perr
			}
		case io.EOF:
			// Zero bytes remaining and no chunk pending: empty-file case
			// (or a file that ended exactly at a chunk boundary, which is
			// already handled by the Peek above).
			final = true
		case io.ErrUnexpectedEOF:
			final = true
			// Pad the final partial chunk with zeros; the sealed plaintext is
			// always chunkSize bytes.
			for i := n; i < int(chunkSize); i++ {
				plain[i] = 0
			}
		default:
			return res, rerr
		}
		if n == 0 && index == 0 {
			// Empty input: no chunk records at all.
			break
		}
		var writeNonce [format.NonceSize]byte
		if err := randomBytes(writeNonce[:]); err != nil {
			return res, err
		}
		aad := chunkAAD(c.h.FileID, index, final)
		copy(record[:format.NonceSize], writeNonce[:])
		sealed := c.enc.Seal(record[:format.NonceSize], writeNonce[:], plain, aad[:])
		if _, err := bw.Write(sealed); err != nil {
			return res, err
		}
		done += int64(n)
		index++
		if opts.Progress != nil {
			opts.Progress(done, total)
		}
		if final {
			break
		}
	}

	if uint64(done) != c.h.PlainSize {
		meta.Size = done
		metaNonce, metaCt, err = c.sealMeta(meta)
		if err != nil {
			return res, err
		}
		hdr, err = c.sealHeader(uint64(done), len(metaCt))
		if err != nil {
			return res, err
		}
		if err := bw.Flush(); err != nil {
			return res, err
		}
		if _, err := ws.Seek(0, io.SeekStart); err != nil {
			return res, err
		}
		if _, err := ws.Write(hdr[:]); err != nil {
			return res, err
		}
		if _, err := ws.Write(metaNonce[:]); err != nil {
			return res, err
		}
		if _, err := ws.Write(metaCt); err != nil {
			return res, err
		}
	} else if err := bw.Flush(); err != nil {
		return res, err
	}

	res.Meta = meta
	res.Meta.Size = done
	res.Header = c.h
	return res, nil
}

// open implements password and recovery-key unlocking.
func open(r io.ReaderAt, fileSize int64, typ byte, secret []byte) (*Reader, error) {
	raw := make([]byte, format.HeaderSize)
	if n, err := r.ReadAt(raw, 0); err != nil && n != format.HeaderSize {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: file is too short", format.ErrFormat)
		}
		return nil, err
	}
	h, err := format.Decode(raw)
	if err != nil {
		return nil, err
	}
	layout, err := h.Layout()
	if err != nil {
		return nil, err
	}
	if fileSize >= 0 && fileSize != layout.FileSize {
		return nil, ErrAuth
	}
	slot, _, ok := h.FindSlot(typ)
	if !ok {
		return nil, ErrAuth
	}
	var kek []byte
	switch typ {
	case format.SlotTypePassword:
		kek, err = passwordKEK(secret, h.Salt[:], h.ArgonTime, h.ArgonMem, h.ArgonPar)
	case format.SlotTypeRecovery:
		kek, err = recoveryKEK(secret, h.FileID)
	default:
		return nil, ErrAuth
	}
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(kek)
	wipe(kek)
	if err != nil {
		return nil, err
	}
	aad := wrapAAD(h.FileID, typ)
	dek, err := gcm.Open(nil, slot.WrapNonce[:], slot.WrappedDEK[:], aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	defer wipe(dek)

	encKey, err := hkdf32(dek, h.FileID[:], infoDataKey)
	if err != nil {
		return nil, err
	}
	metaKey, err := hkdf32(dek, h.FileID[:], infoMetaKey)
	if err != nil {
		return nil, err
	}
	headerKey, err := hkdf32(dek, h.FileID[:], infoHeaderKey)
	if err != nil {
		return nil, err
	}
	defer wipe(headerKey[:])

	// The header MAC is verified as soon as the DEK is available, before any
	// header-supplied offset or size is trusted.
	mac := hmac.New(sha256.New, headerKey[:])
	mac.Write(raw[:format.MACOffset])
	if !hmac.Equal(mac.Sum(nil), h.MAC[:]) {
		return nil, ErrAuth
	}

	metaArea := make([]byte, format.MetaNonceSize+int(h.MetaLen))
	if n, err := r.ReadAt(metaArea, format.HeaderSize); err != nil && n != len(metaArea) {
		if errors.Is(err, io.EOF) {
			return nil, ErrAuth
		}
		return nil, err
	}
	metaAEAD, err := newGCM(metaKey[:])
	wipe(metaKey[:])
	if err != nil {
		return nil, err
	}
	maad := metaAAD(h.FileID)
	metaPlain, err := metaAEAD.Open(nil, metaArea[:format.MetaNonceSize], metaArea[format.MetaNonceSize:], maad[:])
	if err != nil {
		return nil, ErrAuth
	}
	defer wipe(metaPlain)
	var meta Meta
	if err := json.Unmarshal(metaPlain, &meta); err != nil || meta.V != format.Version {
		return nil, ErrAuth
	}
	if meta.Size < 0 || uint64(meta.Size) != h.PlainSize {
		return nil, ErrAuth
	}

	encAEAD, err := newGCM(encKey[:])
	wipe(encKey[:])
	if err != nil {
		return nil, err
	}
	return &Reader{
		r:          r,
		h:          h,
		meta:       meta,
		enc:        encAEAD,
		chunkSize:  int64(h.ChunkSize),
		stride:     layout.ChunkRecordSize,
		dataOffset: layout.DataOffset,
		size:       int64(h.PlainSize),
		chunks:     layout.ChunkCount,
		lastPlain:  layout.LastChunkPlain,
		fileSize:   layout.FileSize,
	}, nil
}

// Open unlocks a CBX2 container with the password. fileSize is the container
// size in bytes and must match the layout implied by the authenticated header.
func Open(r io.ReaderAt, fileSize int64, password []byte) (*Reader, error) {
	return open(r, fileSize, format.SlotTypePassword, password)
}

// InspectHeader reads and validates only the public CBX2 header from r.
func InspectHeader(r io.Reader) (*format.Header, error) {
	raw := make([]byte, format.HeaderSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w: file is too short", format.ErrFormat)
		}
		return nil, err
	}
	return format.Decode(raw)
}

// OpenWithRecovery unlocks a CBX2 container with its recovery key.
func OpenWithRecovery(r io.ReaderAt, fileSize int64, key recovery.Key) (*Reader, error) {
	return open(r, fileSize, format.SlotTypeRecovery, key[:])
}

// Reader provides authenticated sequential and random-access reads.
type Reader struct {
	r          io.ReaderAt
	h          *format.Header
	meta       Meta
	enc        cipher.AEAD
	chunkSize  int64
	stride     int64
	dataOffset int64
	size       int64
	chunks     uint64
	lastPlain  int64
	fileSize   int64
	pos        int64
}

// Size returns the plaintext size in bytes.
func (r *Reader) Size() int64 { return r.size }

// Meta returns the authenticated metadata.
func (r *Reader) Meta() Meta { return r.meta }

// Header returns the authenticated public header.
func (r *Reader) Header() *format.Header { return r.h }

// ChunkCount returns the number of chunk records.
func (r *Reader) ChunkCount() uint64 { return r.chunks }

// readChunkPlain authenticates and decrypts one chunk record. It always
// returns chunkSize bytes (zero-padded for the final chunk); callers slice to
// the plaintext length using lastPlain.
func (r *Reader) readChunkPlain(index uint64) ([]byte, error) {
	if index >= r.chunks {
		return nil, fmt.Errorf("%w: chunk index %d out of range", ErrAuth, index)
	}
	rec := make([]byte, r.stride)
	off := r.dataOffset + int64(index)*r.stride
	if n, err := r.r.ReadAt(rec, off); err != nil && n != len(rec) {
		if errors.Is(err, io.EOF) {
			return nil, ErrAuth
		}
		return nil, err
	}
	final := index == r.chunks-1
	aad := chunkAAD(r.h.FileID, index, final)
	plain, err := r.enc.Open(make([]byte, 0, r.chunkSize), rec[:format.NonceSize], rec[format.NonceSize:], aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	if int64(len(plain)) != r.chunkSize {
		return nil, ErrAuth
	}
	return plain, nil
}

// ReadAt implements io.ReaderAt over the decrypted plaintext.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("cbx2: negative offset")
	}
	if len(p) == 0 {
		if off >= r.size {
			return 0, io.EOF
		}
		return 0, nil
	}
	if off >= r.size {
		return 0, io.EOF
	}
	want := len(p)
	eof := false
	if int64(want) > r.size-off {
		want = int(r.size - off)
		eof = true
	}
	done := 0
	for done < want {
		abs := off + int64(done)
		index := uint64(abs / r.chunkSize)
		in := abs % r.chunkSize
		n := int64(want - done)
		if rem := r.chunkSize - in; n > rem {
			n = rem
		}
		plain, err := r.readChunkPlain(index)
		if err != nil {
			return done, err
		}
		copy(p[done:done+int(n)], plain[in:in+n])
		done += int(n)
	}
	if eof {
		return done, io.EOF
	}
	return done, nil
}

// Read implements sequential io.Reader over the plaintext.
func (r *Reader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	n, err := r.ReadAt(p, r.pos)
	r.pos += int64(n)
	if errors.Is(err, io.EOF) && n > 0 {
		return n, nil
	}
	return n, err
}

// Verify authenticates every chunk record without producing output.
func (r *Reader) Verify() error {
	for i := uint64(0); i < r.chunks; i++ {
		if _, err := r.readChunkPlain(i); err != nil {
			return err
		}
	}
	return nil
}

// Writer is a random-access CBX2 container writer over a regular file. Every
// chunk record is kept fully initialized on disk, so every byte of every
// chunk is authenticated; there is no unauthenticated "hole" state.
type Writer struct {
	f          *os.File
	h          *format.Header
	meta       Meta
	enc        cipher.AEAD
	metaAEAD   cipher.AEAD
	headerKey  [format.KeySize]byte
	chunkSize  int64
	stride     int64
	dataOffset int64
	size       int64
	chunks     uint64
	fileSize   int64
	headerRaw  [format.HeaderSize]byte
	res        Result
}

// NewWriter creates a CBX2 container of opts.Meta.Size plaintext bytes in f.
// All chunk records are initialized (encrypted zeros) so any chunk can be read
// or written at any time. When opts.Recovery is set, the recovery record is
// persisted before the file is reported as created.
func NewWriter(f *os.File, password []byte, opts EncryptOptions) (*Writer, Result, error) {
	var res Result
	c, err := newContainer(password, opts.ChunkSize, opts.Profile, opts.Recovery)
	if err != nil {
		return nil, res, err
	}
	defer c.wipe()

	meta := opts.Meta
	meta.V = format.Version
	if meta.Size < 0 {
		return nil, res, errors.New("random-access writer requires a non-negative size")
	}
	metaNonce, metaCt, err := c.sealMeta(meta)
	if err != nil {
		return nil, res, err
	}
	hdr, err := c.sealHeader(uint64(meta.Size), len(metaCt))
	if err != nil {
		return nil, res, err
	}
	if _, err := f.WriteAt(hdr[:], 0); err != nil {
		return nil, res, err
	}
	if _, err := f.WriteAt(metaNonce[:], format.HeaderSize); err != nil {
		return nil, res, err
	}
	if _, err := f.WriteAt(metaCt, format.HeaderSize+format.MetaNonceSize); err != nil {
		return nil, res, err
	}

	if c.hasRecovery {
		rf, err := c.saveRecovery(opts, meta)
		if err != nil {
			return nil, res, fmt.Errorf("cannot persist recovery key: %w", err)
		}
		res.HasRecovery = true
		res.RecoveryKey = c.recoveryKey
		res.RecoveryFile = rf
		res.RecoveryDir = filepath.Dir(rf)
	}
	abort := func(err error) (*Writer, Result, error) {
		if res.RecoveryFile != "" {
			_ = recovery.DeleteRecord(res.RecoveryFile)
			res.RecoveryFile = ""
			res.RecoveryDir = ""
			res.HasRecovery = false
		}
		res.Wipe()
		return nil, Result{}, err
	}

	layout, err := c.h.Layout()
	if err != nil {
		return abort(err)
	}
	w := &Writer{
		f:          f,
		h:          c.h,
		meta:       meta,
		enc:        c.enc,
		metaAEAD:   c.metaAEAD,
		headerKey:  c.headerKey,
		chunkSize:  int64(c.h.ChunkSize),
		stride:     layout.ChunkRecordSize,
		dataOffset: layout.DataOffset,
		size:       int64(c.h.PlainSize),
		chunks:     layout.ChunkCount,
		fileSize:   layout.FileSize,
		headerRaw:  hdr,
	}

	// Initialize every chunk record by sealing an all-zero plaintext chunk.
	zeros := make([]byte, w.chunkSize)
	for i := uint64(0); i < w.chunks; i++ {
		if err := w.writeChunk(i, zeros, i == w.chunks-1); err != nil {
			return abort(err)
		}
	}
	if err := f.Truncate(layout.FileSize); err != nil {
		return abort(err)
	}
	res.Meta = meta
	res.Header = c.h
	w.res = res
	return w, res, nil
}

// Size returns the current plaintext size in bytes.
func (w *Writer) Size() int64 { return w.size }

// Meta returns the current metadata.
func (w *Writer) Meta() Meta { return w.meta }

// Header returns the current authenticated header.
func (w *Writer) Header() *format.Header { return w.h }

// Result returns the encryption result including the recovery key (if any).
func (w *Writer) Result() Result { return w.res }

// Sync flushes the underlying file to stable storage.
func (w *Writer) Sync() error { return w.f.Sync() }

// Close syncs and closes the underlying file.
func (w *Writer) Close() error {
	if err := w.f.Sync(); err != nil {
		w.f.Close()
		return err
	}
	return w.f.Close()
}

func (w *Writer) writeChunk(index uint64, plain []byte, final bool) error {
	if int64(len(plain)) != w.chunkSize {
		return errors.New("cbx2: chunk plaintext must be chunkSize bytes")
	}
	rec := make([]byte, w.stride)
	var nonce [format.NonceSize]byte
	if err := randomBytes(nonce[:]); err != nil {
		return err
	}
	copy(rec[:format.NonceSize], nonce[:])
	aad := chunkAAD(w.h.FileID, index, final)
	sealed := w.enc.Seal(rec[:format.NonceSize], nonce[:], plain, aad[:])
	if len(sealed) != int(w.stride) {
		return errors.New("cbx2: internal chunk size mismatch")
	}
	if _, err := w.f.WriteAt(rec, w.dataOffset+int64(index)*w.stride); err != nil {
		return err
	}
	return nil
}

func (w *Writer) readChunkPlain(index uint64) ([]byte, error) {
	if index >= w.chunks {
		return nil, fmt.Errorf("%w: chunk index %d out of range", ErrAuth, index)
	}
	rec := make([]byte, w.stride)
	if n, err := w.f.ReadAt(rec, w.dataOffset+int64(index)*w.stride); err != nil && n != len(rec) {
		return nil, err
	}
	final := index == w.chunks-1
	aad := chunkAAD(w.h.FileID, index, final)
	plain, err := w.enc.Open(make([]byte, 0, w.chunkSize), rec[:format.NonceSize], rec[format.NonceSize:], aad[:])
	if err != nil {
		return nil, ErrAuth
	}
	if int64(len(plain)) != w.chunkSize {
		return nil, ErrAuth
	}
	return plain, nil
}

// WriteAt implements io.WriterAt over the plaintext. Writing past the current
// end extends the file (the gap reads as zeros). Each affected chunk is read,
// modified and re-sealed with a fresh random nonce.
func (w *Writer) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("cbx2: negative offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	end := off + int64(len(p))
	if end < off {
		return 0, errors.New("cbx2: offset overflow")
	}
	if end > w.size {
		if err := w.Truncate(end); err != nil {
			return 0, err
		}
	}
	done := 0
	for done < len(p) {
		abs := off + int64(done)
		index := uint64(abs / w.chunkSize)
		in := abs % w.chunkSize
		n := int64(len(p) - done)
		if rem := w.chunkSize - in; n > rem {
			n = rem
		}
		if in == 0 && n == w.chunkSize {
			if err := w.writeChunk(index, p[done:done+int(n)], index == w.chunks-1); err != nil {
				return done, err
			}
			done += int(n)
			continue
		}
		plain, err := w.readChunkPlain(index)
		if err != nil {
			return done, err
		}
		copy(plain[in:in+n], p[done:done+int(n)])
		if index == w.chunks-1 {
			// Bytes beyond the logical end must stay zero so growth within
			// the final chunk never exposes stale plaintext.
			last := w.lastPlainOf()
			for i := last; i < w.chunkSize; i++ {
				plain[i] = 0
			}
		}
		if err := w.writeChunk(index, plain, index == w.chunks-1); err != nil {
			return done, err
		}
		done += int(n)
	}
	return len(p), nil
}

func (w *Writer) lastPlainOf() int64 {
	if w.chunks == 0 {
		return 0
	}
	last := w.size - int64(w.chunks-1)*w.chunkSize
	return last
}

// rewriteHeader re-seals the metadata and header for the current size and
// writes both areas back to the file.
func (w *Writer) rewriteHeader() error {
	w.meta.V = format.Version
	w.meta.Size = w.size
	metaNonce, metaCt, err := w.sealMetaWithMetaAEAD(w.meta)
	if err != nil {
		return err
	}
	w.h.PlainSize = uint64(w.size)
	w.h.MetaLen = uint32(len(metaCt))
	unsigned := w.h.EncodeUnsigned()
	mac := hmac.New(sha256.New, w.headerKey[:])
	mac.Write(unsigned[:])
	copy(w.h.MAC[:], mac.Sum(nil))
	hdr := w.h.Encode()
	if _, err := w.f.WriteAt(metaNonce[:], format.HeaderSize); err != nil {
		return err
	}
	if _, err := w.f.WriteAt(metaCt, format.HeaderSize+format.MetaNonceSize); err != nil {
		return err
	}
	if _, err := w.f.WriteAt(hdr[:], 0); err != nil {
		return err
	}
	w.headerRaw = hdr
	return nil
}

func (w *Writer) sealMetaWithMetaAEAD(meta Meta) ([format.MetaNonceSize]byte, []byte, error) {
	var nonce [format.MetaNonceSize]byte
	meta.V = format.Version
	raw, err := json.Marshal(meta)
	if err != nil {
		return nonce, nil, err
	}
	if len(raw) > format.DefaultMetaPlainLen {
		return nonce, nil, fmt.Errorf("metadata too large (%d bytes)", len(raw))
	}
	padded := make([]byte, format.DefaultMetaPlainLen)
	copy(padded, raw)
	for i := len(raw); i < len(padded); i++ {
		padded[i] = ' '
	}
	if err := randomBytes(nonce[:]); err != nil {
		return nonce, nil, err
	}
	aad := metaAAD(w.h.FileID)
	ct := w.metaAEAD.Seal(nil, nonce[:], padded, aad[:])
	return nonce, ct, nil
}

// Truncate changes the plaintext size, preserving the remaining prefix or
// extending with zero bytes.
func (w *Writer) Truncate(newSize int64) error {
	if newSize < 0 {
		return errors.New("cbx2: negative size")
	}
	if newSize == w.size {
		return nil
	}
	oldSize := w.size
	oldChunks := w.chunks
	newChunks := chunksFor(newSize, w.chunkSize)

	switch {
	case newSize > oldSize:
		// The old final chunk (if any) stops being final when new chunks are
		// added, so its AAD must be recomputed.
		if oldChunks > 0 && newChunks > oldChunks {
			plain, err := w.readChunkPlain(oldChunks - 1)
			if err != nil {
				return err
			}
			if err := w.writeChunk(oldChunks-1, plain, false); err != nil {
				return err
			}
		}
		zeros := make([]byte, w.chunkSize)
		for i := oldChunks; i < newChunks; i++ {
			if err := w.writeChunk(i, zeros, i == newChunks-1); err != nil {
				return err
			}
		}
	case newSize < oldSize:
		if newChunks > 0 {
			idx := newChunks - 1
			plain, err := w.readChunkPlain(idx)
			if err != nil {
				return err
			}
			last := newSize - int64(idx)*w.chunkSize
			for i := last; i < w.chunkSize; i++ {
				plain[i] = 0
			}
			if err := w.writeChunk(idx, plain, true); err != nil {
				return err
			}
		}
		if err := w.f.Truncate(w.dataOffset + int64(newChunks)*w.stride); err != nil {
			return err
		}
	}

	w.size = newSize
	w.chunks = newChunks
	if w.chunks > 0 {
		w.fileSize = w.dataOffset + int64(w.chunks)*w.stride
	} else {
		w.fileSize = w.dataOffset
	}
	return w.rewriteHeader()
}
