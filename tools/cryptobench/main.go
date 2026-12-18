// cryptobench: single-thread in-memory throughput of symmetric AEADs on this machine.
// Not a disk benchmark and not an end-to-end VFS benchmark.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	chunk  = 1 << 20       // 1 MiB
	total  = 512 << 20     // 512 MiB processed per test
	rounds = total / chunk // 512
)

// seal/open both take a reused destination buffer (len 0, cap >= chunk+64).
func bench(name string, seal, open func(dst, in []byte, seq uint64) []byte) {
	buf := make([]byte, chunk)
	for i := range buf {
		buf[i] = byte(i)
	}
	dst := make([]byte, 0, chunk+64)

	// warm-up
	for i := 0; i < 16; i++ {
		dst = seal(dst[:0], buf, uint64(i))
		dst = open(dst[:0], dst, uint64(i))
	}

	sealBytes := 0
	start := time.Now()
	for i := 0; i < rounds; i++ {
		dst = seal(dst[:0], buf, uint64(i))
		sealBytes += len(dst)
	}
	sealDur := time.Since(start)

	// pre-encrypt a few chunks with distinct seq numbers, then time open
	cts := make([][]byte, 4)
	for i := 0; i < 4; i++ {
		cts[i] = seal(make([]byte, 0, chunk+64), buf, uint64(i))
	}
	out := make([]byte, 0, chunk+64)
	openBytes := 0
	start = time.Now()
	for i := 0; i < rounds; i++ {
		out = open(out[:0], cts[i%4], uint64(i%4))
		openBytes += len(out)
	}
	openDur := time.Since(start)

	fmt.Printf("%-28s seal %8.2f GB/s   open %8.2f GB/s  (seal %v, open %v, outlen %d)\n",
		name, float64(sealBytes)/sealDur.Seconds()/1e9, float64(openBytes)/openDur.Seconds()/1e9, sealDur, openDur, openBytes)
}

func main() {
	key := make([]byte, 32)
	rand.Read(key)

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk) // AES-256-GCM, 12B nonce
	nonce12 := make([]byte, 12)
	bench("AES-256-GCM",
		func(dst, plain []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint32(nonce12[0:4], uint32(seq))
			return gcm.Seal(dst, nonce12, plain, nil)
		},
		func(dst, ct []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint32(nonce12[0:4], uint32(seq))
			p, err := gcm.Open(dst, nonce12, ct, nil)
			if err != nil {
				panic(err)
			}
			return p
		})

	// AES-256-CTR (no authentication; disk-like mode)
	iv := make([]byte, 16)
	bench("AES-256-CTR (no auth)",
		func(dst, plain []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint64(iv[0:8], seq)
			d := dst[:chunk]
			cipher.NewCTR(blk, iv).XORKeyStream(d, plain)
			return d
		},
		func(dst, ct []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint64(iv[0:8], seq)
			d := dst[:chunk]
			cipher.NewCTR(blk, iv).XORKeyStream(d, ct)
			return d
		})

	xkey := make([]byte, chacha20poly1305.KeySize)
	rand.Read(xkey)
	xaead, _ := chacha20poly1305.NewX(xkey) // XChaCha20-Poly1305, 24B nonce
	nonce24 := make([]byte, 24)
	bench("XChaCha20-Poly1305",
		func(dst, plain []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint32(nonce24[0:4], uint32(seq))
			return xaead.Seal(dst, nonce24, plain, nil)
		},
		func(dst, ct []byte, seq uint64) []byte {
			binary.LittleEndian.PutUint32(nonce24[0:4], uint32(seq))
			p, err := xaead.Open(dst, nonce24, ct, nil)
			if err != nil {
				panic(err)
			}
			return p
		})
}
