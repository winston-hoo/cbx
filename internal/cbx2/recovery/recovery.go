// Package recovery implements CBX2 recovery keys: a 256-bit random secret
// encoded with Crockford base32 for transcription, plus the on-disk recovery
// record written next to (or, preferably, apart from) encrypted files.
package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cbx/internal/fileio"
)

const (
	KeySize = 32

	RecordFormat  = "CBX2-RECOVERY"
	RecordVersion = 1
	RecordSuffix  = ".recovery.json"

	// crockfordAlphabet excludes I, L, O and U to avoid transcription errors.
	crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// Key is a 256-bit recovery secret.
type Key [KeySize]byte

// ErrInvalidKey is returned when a recovery key string cannot be parsed.
var ErrInvalidKey = errors.New("invalid recovery key")

// Generate returns a fresh random recovery key.
func Generate() (Key, error) {
	var k Key
	if _, err := io.ReadFull(rand.Reader, k[:]); err != nil {
		return Key{}, err
	}
	return k, nil
}

// Wipe zeroes the key material.
func (k *Key) Wipe() {
	for i := range k {
		k[i] = 0
	}
}

// String encodes the key as 52 Crockford base32 characters grouped in 4s with
// dashes: XXXX-XXXX-... (13 groups).
func (k Key) String() string {
	// 256 bits -> 52 five-bit symbols.
	var out [52]byte
	var acc uint32
	var bits uint
	idx := 0
	for _, b := range k {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[idx] = crockfordAlphabet[(acc>>bits)&0x1f]
			idx++
		}
	}
	if bits > 0 {
		out[idx] = crockfordAlphabet[(acc<<(5-bits))&0x1f]
		idx++
	}
	// idx is always 52 for 32 bytes.
	var sb strings.Builder
	for i := 0; i < idx; i++ {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(out[i])
	}
	return sb.String()
}

func digitValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'Z':
		v := strings.IndexByte(crockfordAlphabet, c)
		if v < 0 {
			return 0, false
		}
		return byte(v), true
	}
	return 0, false
}

// Parse decodes a recovery key string. It is lenient about case, dashes,
// spaces and the Crockford look-alikes O->0, I/L->1, but only canonical
// 52-symbol encodings are accepted.
func Parse(s string) (Key, error) {
	var norm []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '-', ' ', '\t', '\r', '\n':
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		norm = append(norm, c)
	}
	if len(norm) != 52 {
		return Key{}, fmt.Errorf("%w: expected 52 symbols, got %d", ErrInvalidKey, len(norm))
	}
	var k Key
	var acc uint32
	var bits uint
	bi := 0
	for _, c := range norm {
		v, ok := digitValue(c)
		if !ok {
			return Key{}, fmt.Errorf("%w: invalid symbol %q", ErrInvalidKey, string(c))
		}
		acc = (acc << 5) | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			k[bi] = byte(acc >> bits)
			bi++
		}
	}
	if bi != KeySize {
		return Key{}, fmt.Errorf("%w: wrong key length", ErrInvalidKey)
	}
	// The remaining 4 bits must be zero padding (canonical encoding).
	if acc&((1<<bits)-1) != 0 {
		return Key{}, fmt.Errorf("%w: non-canonical key encoding", ErrInvalidKey)
	}
	if strings.ReplaceAll(k.String(), "-", "") != string(norm) {
		return Key{}, fmt.Errorf("%w: non-canonical key encoding", ErrInvalidKey)
	}
	return k, nil
}

// Record is the JSON document written to a recovery file.
type Record struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	RecoveryKey string `json:"recovery_key"`
	FileID      string `json:"file_id"`
	FileName    string `json:"file_name,omitempty"`
	Created     string `json:"created"`
	Note        string `json:"note"`
}

// RecordNote is embedded in every recovery record file.
const RecordNote = "This recovery key can decrypt only the CBX2 file with the matching file_id, without the password. " +
	"Keep this file separate from the encrypted file (for example in a password manager or on an offline USB drive): " +
	"anyone who obtains both the recovery file and the encrypted file can read the data."

// NewRecord builds a recovery record for the given key and file.
func NewRecord(key Key, fileID [16]byte, fileName string, now time.Time) Record {
	return Record{
		Format:      RecordFormat,
		Version:     RecordVersion,
		RecoveryKey: key.String(),
		FileID:      hex.EncodeToString(fileID[:]),
		FileName:    fileName,
		Created:     now.Format(time.RFC3339),
		Note:        RecordNote,
	}
}

// DefaultDir returns the directory where recovery records are stored by
// default: $CBX_RECOVERY_DIR if set, otherwise ~/.cbx/recovery.
func DefaultDir() (string, error) {
	if v := os.Getenv("CBX_RECOVERY_DIR"); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory for recovery keys: %w", err)
	}
	return filepath.Join(home, ".cbx", "recovery"), nil
}

// ResolveDir returns dir, or DefaultDir when dir is empty, and ensures the
// directory exists (mode 0700 on POSIX).
func ResolveDir(dir string) (string, error) {
	if dir == "" {
		d, err := DefaultDir()
		if err != nil {
			return "", err
		}
		dir = d
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("cannot create recovery directory %q: %w", abs, err)
	}
	return abs, nil
}

// RecordFileName derives the recovery record filename for an encrypted output
// named outputBase, e.g. "report.pdf.cbx2" + fileID -> "report.pdf-1a2b3c4d.recovery.json".
func RecordFileName(outputBase string, fileID [16]byte) string {
	name := fileio.SanitizeFilename(filepath.Base(outputBase))
	if name == "" {
		name = "file"
	}
	if strings.EqualFold(filepath.Ext(name), ".cbx2") {
		name = name[:len(name)-len(".cbx2")]
	}
	if name == "" {
		name = "file"
	}
	runes := []rune(name)
	if len(runes) > 48 {
		name = string(runes[:48])
	}
	return name + "-" + hex.EncodeToString(fileID[:4]) + RecordSuffix
}

// Save atomically and durably writes a recovery record into dir. It refuses to
// overwrite an existing record and returns the record's absolute path. The
// record file is fsynced before it is renamed into place, so a successful
// return means the recovery key is on disk.
func Save(dir, outputBase string, fileID [16]byte, key Key, fileName string, now time.Time) (string, error) {
	dir, err := ResolveDir(dir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(dir, RecordFileName(outputBase, fileID))
	if _, err := os.Lstat(target); err == nil {
		return "", fmt.Errorf("recovery record %q already exists", target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	rec := NewRecord(key, fileID, fileName, now)
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	af, err := fileio.NewAtomic(dir)
	if err != nil {
		return "", err
	}
	defer af.Abort()
	if _, err := af.Write(raw); err != nil {
		return "", err
	}
	// Commit calls Sync on the file, closes it, and renames it into place.
	if err := af.Commit(target, false); err != nil {
		return "", err
	}
	return target, nil
}

// DeleteRecord removes a recovery record file. It is intended for callers
// that created a record and need to roll it back (e.g. when a subsequent
// encryption step failed before completing). It refuses to delete anything
// that does not parse as a recovery record, so it can never be used to remove
// arbitrary files by mistake.
func DeleteRecord(filePath string) error {
	if _, _, err := Load(filePath); err != nil {
		return fmt.Errorf("refusing to delete %q: %w", filePath, err)
	}
	return os.Remove(filePath)
}

// Load reads a recovery file. It accepts the JSON record written by Save, or
// a plain text file containing only the recovery key string. The returned
// Record may be zero-valued (except RecoveryKey) for a plain key file.
func Load(filePath string) (Record, Key, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return Record{}, Key{}, err
	}
	return ParseRecord(raw)
}

// ParseRecord parses the bytes of a recovery file (JSON record or bare key).
func ParseRecord(raw []byte) (Record, Key, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		var rec Record
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			return Record{}, Key{}, fmt.Errorf("invalid recovery record: %w", err)
		}
		if rec.Format != RecordFormat {
			return Record{}, Key{}, fmt.Errorf("not a CBX2 recovery record (format %q)", rec.Format)
		}
		if rec.Version != RecordVersion {
			return Record{}, Key{}, fmt.Errorf("unsupported recovery record version %d", rec.Version)
		}
		key, err := Parse(rec.RecoveryKey)
		if err != nil {
			return Record{}, Key{}, err
		}
		if rec.FileID != "" {
			b, err := hex.DecodeString(rec.FileID)
			if err != nil || len(b) != 16 {
				return Record{}, Key{}, errors.New("invalid file_id in recovery record")
			}
		}
		return rec, key, nil
	}
	key, err := Parse(trimmed)
	if err != nil {
		return Record{}, Key{}, fmt.Errorf("file is neither a CBX2 recovery record nor a recovery key: %w", err)
	}
	return Record{Format: RecordFormat, Version: RecordVersion, RecoveryKey: key.String()}, key, nil
}

// Fingerprint returns a short non-secret identifier for a key (first 4 bytes of
// SHA-256, hex) usable in logs.
func Fingerprint(key Key) string {
	sum := sha256.Sum256(key[:])
	return hex.EncodeToString(sum[:4])
}
