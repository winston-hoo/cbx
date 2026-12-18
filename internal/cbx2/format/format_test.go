package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func testHeader(t *testing.T) *Header {
	t.Helper()
	h, err := New(Standard, 1<<20, DefaultMetaLen)
	if err != nil {
		t.Fatal(err)
	}
	for i := range h.FileID {
		h.FileID[i] = byte(i + 1)
	}
	for i := range h.Salt {
		h.Salt[i] = byte(i + 101)
	}
	h.PlainSize = 1234567
	h.Slots[0].Type = SlotTypePassword
	for i := range h.Slots[0].WrapNonce {
		h.Slots[0].WrapNonce[i] = byte(i + 7)
	}
	for i := range h.Slots[0].WrappedDEK {
		h.Slots[0].WrappedDEK[i] = byte(i + 3)
	}
	h.Slots[1].Type = SlotTypeRecovery
	h.Slots[1].WrappedDEK[0] = 0xAA
	h.SlotCount = 2
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	h := testHeader(t)
	raw := h.Encode()
	if len(raw) != HeaderSize {
		t.Fatalf("encoded size = %d, want %d", len(raw), HeaderSize)
	}
	if string(raw[0:4]) != "CBX2" {
		t.Fatalf("magic = %q", raw[0:4])
	}
	// Spot-check field offsets.
	if got := binary.LittleEndian.Uint32(raw[40:44]); got != h.ArgonTime {
		t.Fatalf("argon_time offset: %d", got)
	}
	if got := binary.LittleEndian.Uint32(raw[52:56]); got != h.ChunkSize {
		t.Fatalf("chunk_size offset: %d", got)
	}
	if got := binary.LittleEndian.Uint64(raw[56:64]); got != h.PlainSize {
		t.Fatalf("plain_size offset: %d", got)
	}
	if got := binary.LittleEndian.Uint32(raw[64:68]); got != h.MetaLen {
		t.Fatalf("meta_len offset: %d", got)
	}
	if raw[68] != 2 {
		t.Fatalf("slot_count offset = %d", raw[68])
	}
	if raw[72] != SlotTypePassword || raw[72+SlotSize] != SlotTypeRecovery {
		t.Fatalf("slot types not at expected offsets")
	}

	h.MAC[0] = 0x5A
	raw = h.Encode()
	dec, err := Decode(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	re := dec.Encode()
	if !bytes.Equal(raw[:], re[:]) {
		t.Fatalf("round trip differs")
	}
	if dec.Slots != h.Slots {
		t.Fatalf("slots differ after round trip")
	}
	if dec.Salt != h.Salt || dec.FileID != h.FileID {
		t.Fatalf("salt/fileID differ")
	}
	if dec.ArgonTime != Standard.Time || dec.ArgonMem != Standard.MemKiB || dec.ArgonPar != Standard.Parallel {
		t.Fatalf("kdf params differ: %+v", dec)
	}
}

func TestDecodeRejectsBadInput(t *testing.T) {
	h := testHeader(t)
	good := h.Encode()

	if _, err := Decode(good[:HeaderSize-1]); !errors.Is(err, ErrFormat) {
		t.Fatalf("short header: %v", err)
	}
	mutate := func(fn func(*Header)) error {
		cp := testHeader(t)
		fn(cp)
		raw := cp.Encode()
		_, err := Decode(raw[:])
		return err
	}
	cases := []struct {
		name string
		fn   func(*Header)
	}{
		{"version", func(h *Header) { h.Version = 3 }},
		{"flags", func(h *Header) { h.Flags = 1 }},
		{"kdf", func(h *Header) { h.KDFID = 2 }},
		{"aead", func(h *Header) { h.AEADID = 2 }},
		{"argon time low", func(h *Header) { h.ArgonTime = 0 }},
		{"argon time high", func(h *Header) { h.ArgonTime = 11 }},
		{"argon mem low", func(h *Header) { h.ArgonMem = 4096 }},
		{"argon mem high", func(h *Header) { h.ArgonMem = (1 << 20) + 1 }},
		{"argon par", func(h *Header) { h.ArgonPar = 5 }},
		{"reserved", func(h *Header) { h.Reserved[0] = 1 }},
		{"chunk small", func(h *Header) { h.ChunkSize = MinChunkSize - 1 }},
		{"chunk big", func(h *Header) { h.ChunkSize = MaxChunkSize + 1 }},
		{"meta small", func(h *Header) { h.MetaLen = 15 }},
		{"meta big", func(h *Header) { h.MetaLen = MaxMetaLen + 1 }},
		{"meta plain big", func(h *Header) { h.MetaLen = TagSize + MaxMetaPlainLen + 1 }},
		{"slot count zero", func(h *Header) { h.SlotCount = 0 }},
		{"slot count big", func(h *Header) { h.SlotCount = MaxSlots + 1 }},
		{"slot type unknown", func(h *Header) { h.Slots[0].Type = 3 }},
		{"slot type unused", func(h *Header) { h.Slots[0].Type = SlotTypeUnused }},
		{"slot reserved", func(h *Header) { h.Slots[0].Reserved[0] = 1 }},
		{"slot duplicate", func(h *Header) { h.Slots[1].Type = SlotTypePassword }},
		{"unused slot nonzero", func(h *Header) { h.Slots[3].WrappedDEK[5] = 1 }},
	}
	for _, tc := range cases {
		if err := mutate(tc.fn); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", tc.name, err)
		}
	}
	// Bad magic.
	bad := testHeader(t)
	raw := bad.Encode()
	copy(raw[0:4], "CBX1")
	if _, err := Decode(raw[:]); !errors.Is(err, ErrFormat) {
		t.Errorf("bad magic: %v", err)
	}
}

func TestLookupProfile(t *testing.T) {
	for _, name := range []string{"standard", "", "strong"} {
		if _, err := LookupProfile(name); err != nil {
			t.Errorf("LookupProfile(%q): %v", name, err)
		}
	}
	if _, err := LookupProfile("fast"); err == nil {
		t.Error("LookupProfile(fast) should fail")
	}
}

func TestLayout(t *testing.T) {
	cases := []struct {
		plain, chunk uint64
		chunks       uint64
		last         int64
	}{
		{0, 1 << 20, 0, 0},
		{1, 1 << 20, 1, 1},
		{1<<20 - 1, 1 << 20, 1, 1<<20 - 1},
		{1 << 20, 1 << 20, 1, 1 << 20},
		{1<<20 + 1, 1 << 20, 2, 1},
		{3 << 20, 1 << 20, 3, 1 << 20},
		{5 << 19, MinChunkSize, 40, MinChunkSize},
	}
	for _, tc := range cases {
		h := testHeader(t)
		h.ChunkSize = uint32(tc.chunk)
		h.PlainSize = tc.plain
		l, err := h.Layout()
		if err != nil {
			t.Fatal(err)
		}
		if l.ChunkCount != tc.chunks || l.LastChunkPlain != tc.last {
			t.Errorf("plain %d chunk %d: chunks=%d last=%d, want %d/%d", tc.plain, tc.chunk, l.ChunkCount, l.LastChunkPlain, tc.chunks, tc.last)
		}
		wantOffset := int64(HeaderSize + MetaNonceSize + DefaultMetaLen)
		if l.DataOffset != wantOffset {
			t.Errorf("data offset = %d, want %d", l.DataOffset, wantOffset)
		}
		if l.ChunkRecordSize != int64(tc.chunk)+ChunkRecordOverhead {
			t.Errorf("record size = %d", l.ChunkRecordSize)
		}
		wantSize := wantOffset + int64(tc.chunks)*(int64(tc.chunk)+ChunkRecordOverhead)
		if l.FileSize != wantSize {
			t.Errorf("file size = %d, want %d", l.FileSize, wantSize)
		}
	}
	// Plain size beyond int64 must be rejected.
	h := testHeader(t)
	h.PlainSize = 1 << 63
	if _, err := h.Layout(); !errors.Is(err, ErrFormat) {
		t.Errorf("huge plain size: %v", err)
	}
}

func TestFindSlotAndNames(t *testing.T) {
	h := testHeader(t)
	if _, idx, ok := h.FindSlot(SlotTypeRecovery); !ok || idx != 1 {
		t.Fatalf("recovery slot idx=%d ok=%v", idx, ok)
	}
	if _, _, ok := h.FindSlot(7); ok {
		t.Fatal("unknown slot type found")
	}
	names := h.SlotNames()
	if len(names) != 2 || names[0] != "password" || names[1] != "recovery" {
		t.Fatalf("names=%v", names)
	}
	if got := h.ProfileFromHeader(); got != "standard" {
		t.Fatalf("profile=%s", got)
	}
}
