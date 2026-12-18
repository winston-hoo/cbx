package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"cbx/internal/cbx1/format"
)

type refVector struct {
	Name             string `json:"name"`
	Password         string `json:"password"`
	Salt             string `json:"salt"`
	NoncePrefix      string `json:"nonce_prefix"`
	MetaNonce        string `json:"meta_nonce"`
	ArgonTime        uint32 `json:"argon_time"`
	ArgonMemKiB      uint32 `json:"argon_mem_kib"`
	ArgonParallelism uint8  `json:"argon_parallelism"`
	ChunkSize        uint32 `json:"chunk_size"`
	PlaintextHex     string `json:"plaintext_hex"`
	FileHex          string `json:"file_hex"`
	Keys             struct {
		Master string `json:"master"`
		Enc    string `json:"enc"`
		Meta   string `json:"meta"`
	} `json:"keys"`
}

type refFile struct {
	Vectors   []refVector `json:"vectors"`
	Primitive struct {
		XChaCha struct {
			KeyHex        string `json:"key_hex"`
			NonceHex      string `json:"nonce_hex"`
			AADHex        string `json:"aad_hex"`
			PlaintextHex  string `json:"plaintext_hex"`
			CiphertextHex string `json:"ciphertext_hex"`
		} `json:"xchacha20poly1305_aad"`
	} `json:"primitive"`
}

func loadReference(t *testing.T) *refFile {
	t.Helper()
	raw, err := os.ReadFile("../../../testdata/reference.json")
	if err != nil {
		t.Fatalf("read reference vectors: %v", err)
	}
	var rf refFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		t.Fatalf("parse reference vectors: %v", err)
	}
	if len(rf.Vectors) == 0 {
		t.Fatal("no reference vectors")
	}
	return &rf
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// TestReferenceVectorRoundtrip verifies that the Go implementation accepts
// containers produced by an independent implementation (Node crypto +
// libsodium WASM), and that deterministic encryption reproduces them byte for
// byte from the same randomness.
func TestReferenceVectorRoundtrip(t *testing.T) {
	rf := loadReference(t)
	for _, v := range rf.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			file := mustHex(t, v.FileHex)
			wantPlain := mustHex(t, v.PlaintextHex)

			// 1. Decrypt the reference container.
			var out bytes.Buffer
			meta, err := DecryptStream(bytes.NewReader(file), &out, []byte(v.Password), DecryptOptions{})
			if err != nil {
				t.Fatalf("DecryptStream: %v", err)
			}
			if !bytes.Equal(out.Bytes(), wantPlain) {
				t.Fatalf("plaintext mismatch: got %d bytes, want %d", out.Len(), len(wantPlain))
			}
			if meta.V != 1 || meta.Size != int64(len(wantPlain)) {
				t.Fatalf("metadata mismatch: %+v", meta)
			}

			// 2. Re-encrypt with the same deterministic randomness.
			salt := mustHex(t, v.Salt)
			prefix := mustHex(t, v.NoncePrefix)
			metaNonce := mustHex(t, v.MetaNonce)
			orig := randReader
			randReader = bytes.NewReader(concat(salt, prefix, metaNonce))
			defer func() { randReader = orig }()

			var enc bytes.Buffer
			_, err = EncryptStream(bytes.NewReader(wantPlain), &enc, []byte(v.Password), EncryptOptions{
				Profile:   format.KDFProfile{Time: v.ArgonTime, MemKiB: v.ArgonMemKiB, Parallel: v.ArgonParallelism},
				ChunkSize: v.ChunkSize,
				Meta:      meta,
			})
			if err != nil {
				t.Fatalf("EncryptStream: %v", err)
			}
			if !bytes.Equal(enc.Bytes(), file) {
				t.Fatalf("re-encrypted container differs from reference (got %d bytes, want %d)", enc.Len(), len(file))
			}
		})
	}
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestDeriveKeysMatchesReference(t *testing.T) {
	rf := loadReference(t)
	for _, v := range rf.Vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			keys, err := DeriveKeys([]byte(v.Password), mustHex(t, v.Salt), v.ArgonTime, v.ArgonMemKiB, v.ArgonParallelism)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(keys.Enc[:]); got != v.Keys.Enc {
				t.Fatalf("enc key mismatch:\n got %s\nwant %s", got, v.Keys.Enc)
			}
			if got := hex.EncodeToString(keys.Meta[:]); got != v.Keys.Meta {
				t.Fatalf("meta key mismatch:\n got %s\nwant %s", got, v.Keys.Meta)
			}
		})
	}
}

func TestXChaChaPrimitiveVector(t *testing.T) {
	rf := loadReference(t)
	p := rf.Primitive.XChaCha
	aead, err := chacha20poly1305.NewX(mustHex(t, p.KeyHex))
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, mustHex(t, p.NonceHex), mustHex(t, p.PlaintextHex), mustHex(t, p.AADHex))
	want := mustHex(t, p.CiphertextHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("XChaCha20-Poly1305 primitive mismatch:\n got %x\nwant %x", got, want)
	}
	// The first bytes must match the draft-irtf-cfrg-xchacha test vector prefix.
	const draftPrefix = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
	if hex.EncodeToString(want[:32]) != draftPrefix {
		t.Fatalf("reference ciphertext does not match the draft vector prefix")
	}
}
