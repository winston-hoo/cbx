// Package format defines the CBX2 container header and its validation rules.
//
// CBX2 is the random-access, multi-slot format: a fixed 360-byte header with a
// key-slot table (password slot + recovery-key slot), authenticated by a
// header MAC, followed by an encrypted metadata record and fixed-stride data
// chunks sealed with AES-256-GCM.
package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	Magic         = "CBX2"
	Version       = 2
	KDFArgon2id   = 1
	AEADAES256GCM = 1

	// HeaderSize is the total fixed header size in bytes:
	// 72 (fixed fields) + 4*64 (key slots) + 32 (header MAC).
	HeaderSize      = 360
	FixedPrefixSize = 72
	SlotsOffset     = 72
	MACOffset       = 328
	MACSize         = 32
	SlotSize        = 64
	MaxSlots        = 4

	SaltSize            = 16
	FileIDSize          = 16
	MetaNonceSize       = 12
	NonceSize           = 12
	TagSize             = 16
	KeySize             = 32
	WrappedDEKSize      = KeySize + TagSize
	ChunkRecordOverhead = NonceSize + TagSize

	SlotTypeUnused   = 0
	SlotTypePassword = 1
	SlotTypeRecovery = 2

	MinChunkSize    = 64 << 10
	MaxChunkSize    = 64 << 20
	DefaultChunkSz  = 1 << 20
	MinMetaLen      = TagSize
	MaxMetaLen      = 64 << 10
	MaxMetaPlainLen = 4096

	// DefaultMetaLen is the fixed metadata ciphertext length written by this
	// implementation. A fixed area keeps the data offset constant so files
	// can be grown or shrunk in place.
	DefaultMetaLen      = 4096
	DefaultMetaPlainLen = DefaultMetaLen - TagSize

	MinArgonTime        = 1
	MaxArgonTime        = 10
	MinArgonMem         = 8 << 10 // KiB
	MaxArgonMem         = 1 << 20 // KiB
	MinArgonParallelism = 1
	MaxArgonParallelism = 4
)

// ErrFormat is wrapped by every structural validation error.
var ErrFormat = errors.New("invalid or corrupted file")

// Slot is one 64-byte key slot: it wraps the file's random DEK under a KEK
// (password-derived or recovery-key-derived).
type Slot struct {
	Type       byte
	Reserved   [3]byte
	WrapNonce  [NonceSize]byte
	WrappedDEK [WrappedDEKSize]byte
}

// Header is the fixed 360-byte CBX2 header. All multi-byte fields are
// little-endian.
type Header struct {
	Version   byte
	Flags     byte
	KDFID     byte
	AEADID    byte
	FileID    [FileIDSize]byte
	Salt      [SaltSize]byte
	ArgonTime uint32
	ArgonMem  uint32 // KiB
	ArgonPar  byte
	Reserved  [3]byte
	ChunkSize uint32
	PlainSize uint64
	MetaLen   uint32
	SlotCount byte
	Reserved2 [3]byte
	Slots     [MaxSlots]Slot
	MAC       [MACSize]byte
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

// New builds a header with the given profile, chunk size and metadata
// ciphertext length. Key slots are left empty; callers populate them, set
// SlotCount, and then call Validate.
func New(profile KDFProfile, chunkSize uint32, metaLen uint32) (*Header, error) {
	h := &Header{
		Version:   Version,
		Flags:     0,
		KDFID:     KDFArgon2id,
		AEADID:    AEADAES256GCM,
		ArgonTime: profile.Time,
		ArgonMem:  profile.MemKiB,
		ArgonPar:  profile.Parallel,
		ChunkSize: chunkSize,
		MetaLen:   metaLen,
	}
	if err := h.validateBase(); err != nil {
		return nil, err
	}
	return h, nil
}

// Validate checks every header field including the key-slot table.
func (h *Header) Validate() error {
	if err := h.validateBase(); err != nil {
		return err
	}
	if h.SlotCount < 1 || h.SlotCount > MaxSlots {
		return fmt.Errorf("%w: slot_count %d out of range [1,%d]", ErrFormat, h.SlotCount, MaxSlots)
	}
	seen := make(map[byte]bool, h.SlotCount)
	for i := 0; i < MaxSlots; i++ {
		s := &h.Slots[i]
		zero := s.Type == 0 && s.Reserved == [3]byte{} && s.WrapNonce == [NonceSize]byte{} && s.WrappedDEK == [WrappedDEKSize]byte{}
		if i < int(h.SlotCount) {
			if s.Type != SlotTypePassword && s.Type != SlotTypeRecovery {
				return fmt.Errorf("%w: key slot %d has unsupported type %d", ErrFormat, i, s.Type)
			}
			if s.Reserved != [3]byte{} {
				return fmt.Errorf("%w: key slot %d reserved bytes must be zero", ErrFormat, i)
			}
			if seen[s.Type] {
				return fmt.Errorf("%w: duplicate key slot type %d", ErrFormat, s.Type)
			}
			seen[s.Type] = true
		} else if !zero {
			return fmt.Errorf("%w: unused key slot %d must be zero", ErrFormat, i)
		}
	}
	return nil
}

func (h *Header) validateBase() error {
	if h.Version != Version {
		return fmt.Errorf("%w: unsupported version %d", ErrFormat, h.Version)
	}
	if h.Flags != 0 {
		return fmt.Errorf("%w: unsupported flags 0x%02x", ErrFormat, h.Flags)
	}
	if h.KDFID != KDFArgon2id {
		return fmt.Errorf("%w: unsupported kdf id %d", ErrFormat, h.KDFID)
	}
	if h.AEADID != AEADAES256GCM {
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
	if h.Reserved != [3]byte{} {
		return fmt.Errorf("%w: reserved bytes must be zero", ErrFormat)
	}
	if h.Reserved2 != [3]byte{} {
		return fmt.Errorf("%w: reserved bytes must be zero", ErrFormat)
	}
	if h.ChunkSize < MinChunkSize || h.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: chunk_size %d out of range [%d,%d]", ErrFormat, h.ChunkSize, MinChunkSize, MaxChunkSize)
	}
	if h.MetaLen < MinMetaLen || h.MetaLen > MaxMetaLen || int(h.MetaLen)-TagSize > MaxMetaPlainLen {
		return fmt.Errorf("%w: meta_len %d out of range [%d,%d]", ErrFormat, h.MetaLen, MinMetaLen, TagSize+MaxMetaPlainLen)
	}
	return nil
}

// EncodeUnsigned serialises the authenticated header prefix (everything before
// the header MAC) into exactly MACOffset bytes.
func (h *Header) EncodeUnsigned() [MACOffset]byte {
	var b [MACOffset]byte
	copy(b[0:4], Magic)
	b[4] = h.Version
	b[5] = h.Flags
	b[6] = h.KDFID
	b[7] = h.AEADID
	copy(b[8:24], h.FileID[:])
	copy(b[24:40], h.Salt[:])
	binary.LittleEndian.PutUint32(b[40:44], h.ArgonTime)
	binary.LittleEndian.PutUint32(b[44:48], h.ArgonMem)
	b[48] = h.ArgonPar
	copy(b[49:52], h.Reserved[:])
	binary.LittleEndian.PutUint32(b[52:56], h.ChunkSize)
	binary.LittleEndian.PutUint64(b[56:64], h.PlainSize)
	binary.LittleEndian.PutUint32(b[64:68], h.MetaLen)
	b[68] = h.SlotCount
	copy(b[69:72], h.Reserved2[:])
	for i := 0; i < MaxSlots; i++ {
		off := SlotsOffset + i*SlotSize
		s := &h.Slots[i]
		b[off] = s.Type
		copy(b[off+1:off+4], s.Reserved[:])
		copy(b[off+4:off+16], s.WrapNonce[:])
		copy(b[off+16:off+64], s.WrappedDEK[:])
	}
	return b
}

// Encode serialises the header into exactly HeaderSize bytes.
func (h *Header) Encode() [HeaderSize]byte {
	var b [HeaderSize]byte
	u := h.EncodeUnsigned()
	copy(b[:MACOffset], u[:])
	copy(b[MACOffset:], h.MAC[:])
	return b
}

// Decode parses a header and validates its structure. It does not verify the
// header MAC (that requires a key).
func Decode(raw []byte) (*Header, error) {
	if len(raw) != HeaderSize {
		return nil, fmt.Errorf("%w: header too short", ErrFormat)
	}
	if !bytes.Equal(raw[0:4], []byte(Magic)) {
		return nil, fmt.Errorf("%w: bad magic (not a CBX2 file)", ErrFormat)
	}
	h := &Header{
		Version:   raw[4],
		Flags:     raw[5],
		KDFID:     raw[6],
		AEADID:    raw[7],
		ArgonTime: binary.LittleEndian.Uint32(raw[40:44]),
		ArgonMem:  binary.LittleEndian.Uint32(raw[44:48]),
		ArgonPar:  raw[48],
		ChunkSize: binary.LittleEndian.Uint32(raw[52:56]),
		PlainSize: binary.LittleEndian.Uint64(raw[56:64]),
		MetaLen:   binary.LittleEndian.Uint32(raw[64:68]),
		SlotCount: raw[68],
	}
	copy(h.FileID[:], raw[8:24])
	copy(h.Salt[:], raw[24:40])
	copy(h.Reserved[:], raw[49:52])
	copy(h.Reserved2[:], raw[69:72])
	for i := 0; i < MaxSlots; i++ {
		off := SlotsOffset + i*SlotSize
		s := &h.Slots[i]
		s.Type = raw[off]
		copy(s.Reserved[:], raw[off+1:off+4])
		copy(s.WrapNonce[:], raw[off+4:off+16])
		copy(s.WrappedDEK[:], raw[off+16:off+64])
	}
	copy(h.MAC[:], raw[MACOffset:MACOffset+MACSize])
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return h, nil
}

// FindSlot returns the first used slot of the given type, its index and true.
func (h *Header) FindSlot(typ byte) (Slot, int, bool) {
	for i := 0; i < int(h.SlotCount) && i < MaxSlots; i++ {
		if h.Slots[i].Type == typ {
			return h.Slots[i], i, true
		}
	}
	return Slot{}, -1, false
}

// SlotNames returns the human-readable slot types in order.
func (h *Header) SlotNames() []string {
	names := make([]string, 0, h.SlotCount)
	for i := 0; i < int(h.SlotCount) && i < MaxSlots; i++ {
		switch h.Slots[i].Type {
		case SlotTypePassword:
			names = append(names, "password")
		case SlotTypeRecovery:
			names = append(names, "recovery")
		default:
			names = append(names, fmt.Sprintf("unknown-%d", h.Slots[i].Type))
		}
	}
	return names
}

// Layout describes where each chunk lives in a CBX2 container.
type Layout struct {
	// DataOffset is the file offset of chunk record 0.
	DataOffset int64
	// ChunkSize is the plaintext size of every non-final chunk.
	ChunkSize int64
	// ChunkRecordSize is the on-disk size of a full chunk record
	// (12-byte nonce + chunk_size ciphertext + 16-byte tag).
	ChunkRecordSize int64
	// ChunkCount is the number of chunk records (0 for an empty container).
	ChunkCount uint64
	// LastChunkPlain is the plaintext length of the final chunk.
	LastChunkPlain int64
	// FileSize is the exact expected total size of the container.
	FileSize int64
}

// Layout computes and validates the container layout for h.
func (h *Header) Layout() (Layout, error) {
	if err := h.Validate(); err != nil {
		return Layout{}, err
	}
	if h.PlainSize > math.MaxInt64 {
		return Layout{}, fmt.Errorf("%w: plaintext size too large", ErrFormat)
	}
	plain := h.PlainSize
	cs := uint64(h.ChunkSize)
	// An empty container has no chunk records at all.
	chunks := uint64(0)
	if plain > 0 {
		chunks = plain / cs
		if plain%cs != 0 {
			chunks++
		}
	}
	var lastPlain int64
	if chunks > 0 {
		lastPlain = int64(plain - (chunks-1)*cs)
	}
	dataOffset := uint64(HeaderSize) + uint64(MetaNonceSize) + uint64(h.MetaLen)
	// chunks <= MaxInt64/65536 + 1, so chunks*28 cannot overflow uint64.
	// Every chunk record — including the final, partially filled one — is a
	// fixed stride (nonce + chunkSize ciphertext + tag), so random access is
	// O(1) and no record ever needs to be moved.
	total := dataOffset + chunks*(cs+ChunkRecordOverhead)
	if total > math.MaxInt64 {
		return Layout{}, fmt.Errorf("%w: container size overflow", ErrFormat)
	}
	return Layout{
		DataOffset:      int64(dataOffset),
		ChunkSize:       int64(cs),
		ChunkRecordSize: int64(cs + ChunkRecordOverhead),
		ChunkCount:      chunks,
		LastChunkPlain:  int64(lastPlain),
		FileSize:        int64(total),
	}, nil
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
