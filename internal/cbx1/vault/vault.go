// Package vault implements the CBX1 key derivation and streaming
// XChaCha20-Poly1305 authenticated encryption.
package vault

import (
	"bufio"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"cbx/internal/cbx1/format"
)

// ErrAuth is returned whenever decryption authentication fails. It deliberately
// does not distinguish a wrong password from tampered or truncated data.
var ErrAuth = errors.New("incorrect password or corrupted file")

const (
	infoEncKey  = "CBX1 enc"
	infoMetaKey = "CBX1 meta"
)

// Meta is the encrypted metadata stored in the CBX1 container.
type Meta struct {
	V     int    `json:"v"`
	Name  string `json:"name,omitempty"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime,omitempty"`
}

// EncryptOptions configures EncryptStream.
type EncryptOptions struct {
	Profile   format.KDFProfile
	ChunkSize uint32 // 0 means format.DefaultChunkSz
	Meta      Meta   // Name/MTime/Size are stored encrypted; V is forced to 1
	Progress  func(done, total int64)
}

// DecryptOptions configures DecryptStream.
type DecryptOptions struct {
	Progress func(done, total int64)
}

// Keys holds the derived content and metadata keys. Call Wipe when finished.
type Keys struct {
	Enc  [32]byte
	Meta [32]byte
}

// Wipe zeroes the key material.
func (k *Keys) Wipe() {
	for i := range k.Enc {
		k.Enc[i] = 0
	}
	for i := range k.Meta {
		k.Meta[i] = 0
	}
}

// DeriveKeys runs Argon2id and splits the master key with HKDF-SHA256.
func DeriveKeys(password, salt []byte, argonTime, argonMemKiB uint32, argonPar uint8) (*Keys, error) {
	if len(salt) != format.SaltSize {
		return nil, fmt.Errorf("salt must be %d bytes", format.SaltSize)
	}
	master := argon2.IDKey(password, salt, argonTime, argonMemKiB, argonPar, format.KeySize)
	defer wipe(master)
	k := &Keys{}
	enc, err := hkdf.Key(sha256.New, master, salt, infoEncKey, format.KeySize)
	if err != nil {
		return nil, err
	}
	meta, err := hkdf.Key(sha256.New, master, salt, infoMetaKey, format.KeySize)
	if err != nil {
		return nil, err
	}
	copy(k.Enc[:], enc)
	copy(k.Meta[:], meta)
	wipe(enc)
	wipe(meta)
	return k, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// randReader is a test seam for deterministic known-answer tests. Production
// code always reads from crypto/rand.Reader.
var randReader io.Reader = rand.Reader

func randomBytes(b []byte) error {
	_, err := io.ReadFull(randReader, b)
	return err
}

// chunkAAD builds the 41-byte AAD for chunk i.
func chunkAAD(base [32]byte, counter uint64, final bool) [format.ChunkAADSize]byte {
	var aad [format.ChunkAADSize]byte
	copy(aad[:32], base[:])
	binary.LittleEndian.PutUint64(aad[32:40], counter)
	if final {
		aad[40] = 1
	}
	return aad
}

func chunkNonce(prefix [16]byte, counter uint64) [24]byte {
	var n [24]byte
	copy(n[:16], prefix[:])
	binary.LittleEndian.PutUint64(n[16:24], counter)
	return n
}

// EncryptStream encrypts r into w as a CBX1 container. It returns the metadata
// that was sealed into the file. On error, w may contain partial output and the
// caller is responsible for discarding it.
func EncryptStream(r io.Reader, w io.Writer, password []byte, opts EncryptOptions) (Meta, error) {
	meta := opts.Meta
	meta.V = format.Version

	chunkSize := opts.ChunkSize
	if chunkSize == 0 {
		chunkSize = format.DefaultChunkSz
	}
	if chunkSize < format.MinChunkSize || chunkSize > format.MaxChunkSize {
		return meta, fmt.Errorf("chunk size %d out of range", chunkSize)
	}
	profile := opts.Profile
	if profile.Time == 0 && profile.MemKiB == 0 && profile.Parallel == 0 {
		profile = format.Standard
	}
	if profile.Time < format.MinArgonTime || profile.Time > format.MaxArgonTime ||
		profile.MemKiB < format.MinArgonMem || profile.MemKiB > format.MaxArgonMem ||
		profile.Parallel < format.MinArgonParallelism || profile.Parallel > format.MaxArgonParallelism {
		return meta, errors.New("invalid KDF profile")
	}

	metaPlain, err := json.Marshal(meta)
	if err != nil {
		return meta, err
	}
	if len(metaPlain) > format.MaxMetaPlainLen {
		return meta, fmt.Errorf("metadata too large (%d bytes)", len(metaPlain))
	}

	h, err := format.New(profile, chunkSize, uint32(len(metaPlain)+format.TagSize))
	if err != nil {
		return meta, err
	}
	if err := randomBytes(h.Salt[:]); err != nil {
		return meta, err
	}
	if err := randomBytes(h.NoncePrefix[:]); err != nil {
		return meta, err
	}
	var metaNonce [format.MetaNonceSize]byte
	if err := randomBytes(metaNonce[:]); err != nil {
		return meta, err
	}

	keys, err := DeriveKeys(password, h.Salt[:], h.ArgonTime, h.ArgonMem, h.ArgonPar)
	if err != nil {
		return meta, err
	}
	defer keys.Wipe()

	headerRaw := h.Encode()
	metaAEAD, err := chacha20poly1305.NewX(keys.Meta[:])
	if err != nil {
		return meta, err
	}
	metaCipher := metaAEAD.Seal(nil, metaNonce[:], metaPlain, headerRaw[:])
	wipe(metaPlain)

	// aadBase = SHA256(header || meta_nonce || meta_ciphertext)
	hasher := sha256.New()
	hasher.Write(headerRaw[:])
	hasher.Write(metaNonce[:])
	hasher.Write(metaCipher)
	var aadBase [32]byte
	hasher.Sum(aadBase[:0])

	if _, err := w.Write(headerRaw[:]); err != nil {
		return meta, err
	}
	if _, err := w.Write(metaNonce[:]); err != nil {
		return meta, err
	}
	if _, err := w.Write(metaCipher); err != nil {
		return meta, err
	}

	encAEAD, err := chacha20poly1305.NewX(keys.Enc[:])
	if err != nil {
		return meta, err
	}

	br := bufio.NewReaderSize(r, 64<<10)
	chunk := make([]byte, chunkSize)
	var sealed []byte
	var counter uint64
	var done int64
	total := meta.Size
	if opts.Progress != nil {
		opts.Progress(0, total)
	}

	for {
		n, rerr := io.ReadFull(br, chunk)
		var final bool
		switch rerr {
		case nil:
			// Full chunk read; peek to see whether more data follows.
			_, perr := br.Peek(1)
			if perr == io.EOF {
				final = true
			} else if perr != nil {
				return meta, perr
			}
		case io.EOF:
			// No data at all: empty final chunk.
			final = true
		case io.ErrUnexpectedEOF:
			final = true
		default:
			return meta, rerr
		}

		aad := chunkAAD(aadBase, counter, final)
		nonce := chunkNonce(h.NoncePrefix, counter)
		sealed = encAEAD.Seal(sealed[:0], nonce[:], chunk[:n], aad[:])
		if _, err := w.Write(sealed); err != nil {
			return meta, err
		}
		done += int64(n)
		if opts.Progress != nil {
			opts.Progress(done, total)
		}
		counter++
		if final {
			break
		}
	}
	return meta, nil
}

// DecryptStream authenticates and decrypts a CBX1 container from r into w.
// Nothing from w should be trusted if an error is returned; callers writing to
// files must use a temporary file and only rename it on success.
func DecryptStream(r io.Reader, w io.Writer, password []byte, opts DecryptOptions) (Meta, error) {
	var meta Meta
	br := bufio.NewReaderSize(r, 64<<10)

	headerRaw := make([]byte, format.HeaderSize)
	if _, err := io.ReadFull(br, headerRaw); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, fmt.Errorf("%w: file is too short", format.ErrFormat)
		}
		return meta, err
	}
	h, err := format.Decode(headerRaw)
	if err != nil {
		return meta, err
	}

	metaNonce := make([]byte, format.MetaNonceSize)
	if _, err := io.ReadFull(br, metaNonce); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, ErrAuth
		}
		return meta, err
	}
	metaCipher := make([]byte, h.MetaLen)
	if _, err := io.ReadFull(br, metaCipher); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, ErrAuth
		}
		return meta, err
	}
	if int(h.MetaLen)-format.TagSize > format.MaxMetaPlainLen {
		return meta, fmt.Errorf("%w: metadata too large", format.ErrFormat)
	}
	// Data section must contain at least one tag.
	if _, err := br.Peek(1); err != nil {
		if errors.Is(err, io.EOF) {
			return meta, ErrAuth
		}
		return meta, err
	}

	keys, err := DeriveKeys(password, h.Salt[:], h.ArgonTime, h.ArgonMem, h.ArgonPar)
	if err != nil {
		return meta, err
	}
	defer keys.Wipe()

	metaAEAD, err := chacha20poly1305.NewX(keys.Meta[:])
	if err != nil {
		return meta, err
	}
	metaPlain, err := metaAEAD.Open(nil, metaNonce, metaCipher, headerRaw)
	if err != nil {
		return meta, ErrAuth
	}
	defer wipe(metaPlain)
	if err := json.Unmarshal(metaPlain, &meta); err != nil || meta.V != format.Version {
		return Meta{}, ErrAuth
	}
	if meta.Size < 0 {
		return Meta{}, ErrAuth
	}

	hasher := sha256.New()
	hasher.Write(headerRaw)
	hasher.Write(metaNonce)
	hasher.Write(metaCipher)
	var aadBase [32]byte
	hasher.Sum(aadBase[:0])

	encAEAD, err := chacha20poly1305.NewX(keys.Enc[:])
	if err != nil {
		return meta, err
	}

	chunkSize := int(h.ChunkSize)
	sealed := make([]byte, chunkSize+format.TagSize)
	plain := make([]byte, 0, chunkSize)
	var counter uint64
	var done int64
	total := meta.Size
	if opts.Progress != nil {
		opts.Progress(0, total)
	}

	for {
		n, rerr := io.ReadFull(br, sealed)
		var final bool
		switch rerr {
		case nil:
			_, perr := br.Peek(1)
			if perr == io.EOF {
				final = true
			} else if perr != nil {
				return meta, perr
			}
		case io.EOF, io.ErrUnexpectedEOF:
			final = true
		default:
			return meta, rerr
		}
		if n < format.TagSize {
			// A final chunk shorter than its own tag (or no data at all).
			return meta, ErrAuth
		}

		aad := chunkAAD(aadBase, counter, final)
		nonce := chunkNonce(h.NoncePrefix, counter)
		plain, err = encAEAD.Open(plain[:0], nonce[:], sealed[:n], aad[:])
		if err != nil {
			return Meta{}, ErrAuth
		}
		if len(plain) > 0 {
			if _, err := w.Write(plain); err != nil {
				return Meta{}, err
			}
		}
		done += int64(len(plain))
		if opts.Progress != nil {
			opts.Progress(done, total)
		}
		counter++
		if final {
			break
		}
	}
	if done != meta.Size {
		return Meta{}, ErrAuth
	}
	return meta, nil
}

// InspectHeader reads and validates only the public header from r.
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

// DecryptMeta derives keys from password and authenticates the metadata block,
// returning the plain metadata without decrypting the data section.
func DecryptMeta(r io.Reader, password []byte) (Meta, *format.Header, error) {
	var meta Meta
	raw := make([]byte, format.HeaderSize)
	if _, err := io.ReadFull(r, raw); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, nil, fmt.Errorf("%w: file is too short", format.ErrFormat)
		}
		return meta, nil, err
	}
	h, err := format.Decode(raw)
	if err != nil {
		return meta, nil, err
	}
	nonce := make([]byte, format.MetaNonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, h, ErrAuth
		}
		return meta, h, err
	}
	cipher := make([]byte, h.MetaLen)
	if _, err := io.ReadFull(r, cipher); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return meta, h, ErrAuth
		}
		return meta, h, err
	}
	keys, err := DeriveKeys(password, h.Salt[:], h.ArgonTime, h.ArgonMem, h.ArgonPar)
	if err != nil {
		return meta, h, err
	}
	defer keys.Wipe()
	aead, err := chacha20poly1305.NewX(keys.Meta[:])
	if err != nil {
		return meta, h, err
	}
	plain, err := aead.Open(nil, nonce, cipher, raw)
	if err != nil {
		return meta, h, ErrAuth
	}
	defer wipe(plain)
	if err := json.Unmarshal(plain, &meta); err != nil || meta.V != format.Version {
		return Meta{}, h, ErrAuth
	}
	return meta, h, nil
}
