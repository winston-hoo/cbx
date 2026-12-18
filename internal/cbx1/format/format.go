// Package format defines the CBX1 container header and its validation rules.
package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Magic           = "CBX1"
	Version         = 1
	KDFArgon2id     = 1
	AEADXChaCha20   = 1
	HeaderSize      = 60
	SaltSize        = 16
	NoncePrefixSize = 16
	MetaNonceSize   = 24
	TagSize         = 16
	KeySize         = 32
	// ChunkAADSize is SHA256 (32) + counter (8) + is_final (1).
	ChunkAADSize = 41

	MinChunkSize    = 64 << 10
	MaxChunkSize    = 64 << 20
	DefaultChunkSz  = 4 << 20
	MinMetaLen      = TagSize
	MaxMetaLen      = 64 << 10
	MaxMetaPlainLen = 4096

	MinArgonTime        = 1
	MaxArgonTime        = 10
	MinArgonMem         = 8 << 10 // KiB
	MaxArgonMem         = 1 << 20 // KiB
	MinArgonParallelism = 1
	MaxArgonParallelism = 4

	metaLenOffset = 56
)

// ErrFormat is wrapped by every structural validation error.
var ErrFormat = errors.New("invalid or corrupted file")

// Header is the fixed 60-byte CBX1 header. All multi-byte fields are little-endian.
type Header struct {
	Version     byte
	Flags       byte
	KDFID       byte
	AEADID      byte
	Salt        [SaltSize]byte
	ArgonTime   uint32
	ArgonMem    uint32 // KiB
	ArgonPar    byte
	Reserved    [3]byte
	ChunkSize   uint32
	NoncePrefix [NoncePrefixSize]byte
	MetaLen     uint32
}

// KDFProfile is a named Argon2id cost profile used when encrypting.
type KDFProfile struct {
	Name     string
	Time     uint32
	MemKiB   uint32
	Parallel byte
}

// Standard is the default cost profile.
var Standard = KDFProfile{Name: "standard", Time: 3, MemKiB: 64 << 10, Parallel: 1}

// Strong is the high-cost profile.
var Strong = KDFProfile{Name: "strong", Time: 4, MemKiB: 256 << 10, Parallel: 1}

// LookupProfile returns the profile by name ("standard" or "strong").
func LookupProfile(name string) (KDFProfile, error) {
	switch name {
	case "standard", "":
		return Standard, nil
	case "strong":
		return Strong, nil
	default:
		return KDFProfile{}, fmt.Errorf("unknown kdf profile %q (want standard or strong)", name)
	}
}

// New builds a header with the given profile and metadata ciphertext length.
func New(profile KDFProfile, chunkSize uint32, metaLen uint32) (*Header, error) {
	h := &Header{
		Version:   Version,
		Flags:     0,
		KDFID:     KDFArgon2id,
		AEADID:    AEADXChaCha20,
		ArgonTime: profile.Time,
		ArgonMem:  profile.MemKiB,
		ArgonPar:  profile.Parallel,
		ChunkSize: chunkSize,
		MetaLen:   metaLen,
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return h, nil
}

// Encode serialises the header into exactly HeaderSize bytes.
func (h *Header) Encode() [HeaderSize]byte {
	var b [HeaderSize]byte
	copy(b[0:4], Magic)
	b[4] = h.Version
	b[5] = h.Flags
	b[6] = h.KDFID
	b[7] = h.AEADID
	copy(b[8:24], h.Salt[:])
	binary.LittleEndian.PutUint32(b[24:28], h.ArgonTime)
	binary.LittleEndian.PutUint32(b[28:32], h.ArgonMem)
	b[32] = h.ArgonPar
	copy(b[33:36], h.Reserved[:])
	binary.LittleEndian.PutUint32(b[36:40], h.ChunkSize)
	copy(b[40:56], h.NoncePrefix[:])
	binary.LittleEndian.PutUint32(b[metaLenOffset:60], h.MetaLen)
	return b
}

// Decode parses a header and validates it.
func Decode(raw []byte) (*Header, error) {
	if len(raw) != HeaderSize {
		return nil, fmt.Errorf("%w: header too short", ErrFormat)
	}
	if !bytes.Equal(raw[0:4], []byte(Magic)) {
		return nil, fmt.Errorf("%w: bad magic (not a CBX1 file)", ErrFormat)
	}
	h := &Header{
		Version:   raw[4],
		Flags:     raw[5],
		KDFID:     raw[6],
		AEADID:    raw[7],
		ArgonTime: binary.LittleEndian.Uint32(raw[24:28]),
		ArgonMem:  binary.LittleEndian.Uint32(raw[28:32]),
		ArgonPar:  raw[32],
		ChunkSize: binary.LittleEndian.Uint32(raw[36:40]),
		MetaLen:   binary.LittleEndian.Uint32(raw[metaLenOffset:60]),
	}
	copy(h.Salt[:], raw[8:24])
	copy(h.Reserved[:], raw[33:36])
	copy(h.NoncePrefix[:], raw[40:56])
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return h, nil
}

// Validate checks every header field against the CBX1 limits.
func (h *Header) Validate() error {
	if h.Version != Version {
		return fmt.Errorf("%w: unsupported version %d", ErrFormat, h.Version)
	}
	if h.Flags != 0 {
		return fmt.Errorf("%w: unsupported flags 0x%02x", ErrFormat, h.Flags)
	}
	if h.KDFID != KDFArgon2id {
		return fmt.Errorf("%w: unsupported kdf id %d", ErrFormat, h.KDFID)
	}
	if h.AEADID != AEADXChaCha20 {
		return fmt.Errorf("%w: unsupported aead id %d", ErrFormat, h.AEADID)
	}
	if h.ArgonTime < MinArgonTime || h.ArgonTime > MaxArgonTime {
		return fmt.Errorf("%w: argon_time %d out of range [%d,%d]", ErrFormat, h.ArgonTime, MinArgonTime, MaxArgonTime)
	}
	if h.ArgonMem < MinArgonMem || h.ArgonMem > MaxArgonMem {
		return fmt.Errorf("%w: argon_mem %d KiB out of range [%d,%d]", ErrFormat, h.ArgonMem, MinArgonMem, MaxArgonMem)
	}
	if h.ArgonPar < MinArgonParallelism || h.ArgonPar > MaxArgonParallelism {
		return fmt.Errorf("%w: argon_parallelism %d out of range [%d,%d]", ErrFormat, h.ArgonPar, MinArgonParallelism, MaxArgonParallelism)
	}
	if h.Reserved != [3]byte{0, 0, 0} {
		return fmt.Errorf("%w: reserved bytes must be zero", ErrFormat)
	}
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk_size %d out of range [%d,%d]", ErrFormat, h.ChunkSize, MinChunkSize, MaxChunkSize)
	}
	if h.MetaLen < MinMetaLen || h.MetaLen > MaxMetaLen {
		return fmt.Errorf("%w: meta_len %d out of range [%d,%d]", ErrFormat, h.MetaLen, MinMetaLen, MaxMetaLen)
	}
	return nil
}

// ProfileFromHeader returns the cost profile name implied by the header.
func (h *Header) ProfileFromHeader() string {
	switch {
	case h.ArgonTime == Strong.Time && h.ArgonMem == Strong.MemKiB && h.ArgonPar == Strong.Parallel:
		return Strong.Name
	case h.ArgonTime == Standard.Time && h.ArgonMem == Standard.MemKiB && h.ArgonPar == Standard.Parallel:
		return Standard.Name
	default:
		return "custom"
	}
}
