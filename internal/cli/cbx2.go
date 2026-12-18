package cli

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cbx/internal/cbx2/format"
	"cbx/internal/cbx2/recovery"
	"cbx/internal/cbx2/vault"
	"cbx/internal/fileio"
)

// cbx2Options are the flags of the CBX2 subcommands.
type cbx2Options struct {
	commonOpts
	recovery     bool
	recoveryDir  string
	recoveryFile string
	recoveryName string
	kdf          string
	chunkSize    string
}

func newCBX2Flags(fs *flag.FlagSet, withRM, withEncrypt bool) (*commonFlags, *cbx2Options) {
	cf := newCommonFlags(fs, withRM)
	o := &cbx2Options{}
	if withEncrypt {
		fs.BoolVar(&o.recovery, "recovery", true, "create and persist a recovery key with the encrypted file")
		fs.StringVar(&o.recoveryDir, "recovery-dir", "", "directory for the recovery record (default: $CBX_RECOVERY_DIR or ~/.cbx/recovery)")
		fs.StringVar(&o.kdf, "kdf", "standard", `KDF profile: "standard" or "strong"`)
		fs.StringVar(&o.chunkSize, "chunk-size", "1M", "plaintext chunk size (64K..64M)")
	} else {
		fs.StringVar(&o.recoveryFile, "recovery-file", "", "use this recovery record/key file instead of the password")
	}
	return cf, o
}

func (o *cbx2Options) apply(cf *commonFlags) { o.commonOpts = cf.common() }

// readHeaderFileID reads only the public file id (bytes 8..24) from path.
func readHeaderFileID(path string) ([format.FileIDSize]byte, bool) {
	var id [format.FileIDSize]byte
	f, err := os.Open(path)
	if err != nil {
		return id, false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != format.Magic {
		return id, false
	}
	if _, err := f.Seek(8, io.SeekStart); err != nil {
		return id, false
	}
	if _, err := io.ReadFull(f, id[:]); err != nil {
		return id, false
	}
	return id, true
}

// openWithRecoveryFile unlocks the container at path using an explicit
// recovery record or key file.
func openWithRecoveryFile(path string, f io.ReaderAt, size int64, explicit string) (*vault.Reader, recovery.Record, error) {
	rec, key, err := recovery.Load(explicit)
	if err != nil {
		return nil, recovery.Record{}, fmt.Errorf("cannot load recovery file %q: %w", explicit, err)
	}
	defer key.Wipe()
	if rec.FileID != "" {
		if id, ok := readHeaderFileID(path); ok && rec.FileID != hex.EncodeToString(id[:]) {
			return nil, recovery.Record{}, fmt.Errorf("recovery record %q belongs to a different file (file_id mismatch)", explicit)
		}
	}
	r, err := vault.OpenWithRecovery(f, size, key)
	if err != nil {
		return nil, recovery.Record{}, err
	}
	return r, rec, nil
}

// findRecoveryRecord looks for a recovery record whose file_id matches the
// container's file_id inside dir. It returns "" when none matches.
func findRecoveryRecord(dir string, fileID [format.FileIDSize]byte) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	want := hex.EncodeToString(fileID[:])
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), recovery.RecordSuffix) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		rec, _, err := recovery.Load(p)
		if err != nil {
			continue
		}
		if rec.FileID != "" && strings.EqualFold(rec.FileID, want) {
			return p
		}
	}
	return ""
}

// readPasswordOrRecovery opens the container with the password, or with the
// explicit recovery file when one was given. When the password fails and
// autoFallback is true, it searches the default recovery directory for a
// record whose file_id matches this container and uses it.
func readPasswordOrRecovery(env *Env, o commonOpts, recoveryFile, path string, f *os.File, size int64, autoFallback bool) (*vault.Reader, string, error) {
	if recoveryFile != "" {
		r, _, err := openWithRecoveryFile(path, f, size, recoveryFile)
		if err != nil {
			return nil, "", err
		}
		return r, "recovery", nil
	}
	ps, err := newPasswordSource(env, o.passwordFile, o.passwordStdin)
	if err != nil {
		return nil, "", err
	}
	pw, err := ps.read(false, "Password: ", "")
	if err != nil {
		return nil, "", err
	}
	defer wipePassword(pw)
	r, err := vault.Open(f, size, pw)
	if err == nil {
		return r, "password", nil
	}
	if !autoFallback || !errors.Is(err, vault.ErrAuth) {
		return nil, "", err
	}
	id, ok := readHeaderFileID(path)
	if !ok {
		return nil, "", err
	}
	dir, derr := recovery.ResolveDir("")
	if derr != nil {
		return nil, "", err
	}
	recPath := findRecoveryRecord(dir, id)
	if recPath == "" {
		return nil, "", err
	}
	r2, _, rerr := openWithRecoveryFile(path, f, size, recPath)
	if rerr != nil {
		return nil, "", err
	}
	if !o.quiet && !o.json {
		fmt.Fprintf(env.Stderr, "password failed; unlocked with the persisted recovery record %s\n", recPath)
	}
	return r2, "recovery-auto:" + recPath, nil
}

// cmdRecover2 decrypts a container using a recovery record (or bare recovery
// key file), which may be passed explicitly or discovered in the default
// recovery directory by the container's file_id.
func cmdRecover2(env *Env, args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	cf, c2 := newCBX2Flags(fs, true, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("recover expects exactly one .cbx2 file")
	}
	c2.apply(cf)
	o := c2.commonOpts
	input := pos[0]
	st, err := os.Stat(input)
	if err != nil {
		return fmt.Errorf("cannot read input: %w", err)
	}
	if st.IsDir() {
		return usageErr("%q is a directory", input)
	}
	output := o.out
	if output == "" {
		output = defaultDecryptOutput(input)
	}
	if fileio.SamePath(input, output) {
		return usageErr("output path must differ from input path")
	}
	if _, err := os.Stat(output); err == nil && !o.force {
		return &codedError{code: ExitConflict, err: fmt.Errorf("output file %q already exists (use --force to overwrite)", output)}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check output path: %w", err)
	}
	if dir := filepath.Dir(output); dir != "" {
		if d, derr := os.Stat(dir); derr != nil || !d.IsDir() {
			return fmt.Errorf("output directory %q does not exist", dir)
		}
	}

	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()

	recPath := c2.recoveryFile
	if recPath == "" {
		id, ok := readHeaderFileID(input)
		if !ok {
			return fmt.Errorf("%w: not a CBX2 file", format.ErrFormat)
		}
		dir, derr := recovery.ResolveDir("")
		if derr != nil {
			return derr
		}
		recPath = findRecoveryRecord(dir, id)
		if recPath == "" {
			return fmt.Errorf("no recovery record for this file was found in %s (use --recovery-file to point at one)", dir)
		}
	}
	reader, _, err := openWithRecoveryFile(input, in, st.Size(), recPath)
	if err != nil {
		return err
	}

	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("cannot create temporary file: %w", err)
	}
	defer af.Abort()
	prog := newProgress(env, o)
	if err := decryptReader(env, reader, af, prog); err != nil {
		return err
	}
	_ = in.Close()
	prog.finish()
	if err := af.Commit(output, o.force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return &codedError{code: ExitConflict, err: err}
		}
		return fmt.Errorf("cannot write output: %w", err)
	}
	meta := reader.Meta()
	if meta.MTime > 0 {
		mt := time.Unix(meta.MTime, 0)
		_ = os.Chtimes(output, mt, mt)
	}
	if o.rm {
		if err := os.Remove(input); err != nil && !o.quiet {
			fmt.Fprintf(env.Stderr, "warning: could not remove %s: %v\n", input, err)
		}
	}
	if o.json {
		return writeJSON(env.Stdout, map[string]any{
			"ok":            true,
			"command":       "recover",
			"format":        "CBX2",
			"input":         input,
			"output":        output,
			"original_name": meta.Name,
			"size":          meta.Size,
			"recovery_file": recPath,
			"removed":       o.rm,
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "Recovered: %s -> %s (%s) using %s\n", filepath.Base(input), output, humanSize(meta.Size), recPath)
	}
	return nil
}

func cmdEncrypt2(env *Env, args []string) error {
	fs := flag.NewFlagSet("encrypt2", flag.ContinueOnError)
	cf, c2 := newCBX2Flags(fs, true, true)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("encrypt2 expects exactly one input file")
	}
	c2.apply(cf)
	o := c2.commonOpts
	profile, err := format.LookupProfile(c2.kdf)
	if err != nil {
		return usageErr("%v", err)
	}
	chunkSize, err := parseSize(c2.chunkSize)
	if err != nil {
		return usageErr("%v", err)
	}

	input := pos[0]
	st, err := os.Stat(input)
	if err != nil {
		return fmt.Errorf("cannot read input: %w", err)
	}
	if st.IsDir() {
		return usageErr("%q is a directory; directories are not supported yet", input)
	}
	output := o.out
	if output == "" {
		output = input + ".cbx2"
	}
	if fileio.SamePath(input, output) {
		return usageErr("output path must differ from input path")
	}
	if _, err := os.Lstat(output); err == nil && !o.force {
		return &codedError{code: ExitConflict, err: fmt.Errorf("output file %q already exists (use --force to overwrite)", output)}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check output path: %w", err)
	}
	if dir := filepath.Dir(output); dir != "" {
		if d, derr := os.Stat(dir); derr != nil || !d.IsDir() {
			return fmt.Errorf("output directory %q does not exist", dir)
		}
	}

	// Resolve the recovery directory before any work so an unwritable location
	// fails fast and clearly. The default is a dedicated directory, NOT the
	// encrypted file's own folder, so a shared/synced folder never contains
	// both the ciphertext and the key that unlocks it.
	recDir := c2.recoveryDir
	if c2.recovery {
		if recDir == "" {
			recDir = os.Getenv("CBX_RECOVERY_DIR")
		}
		recDir, err = recovery.ResolveDir(recDir)
		if err != nil {
			return fmt.Errorf("cannot prepare recovery directory: %w", err)
		}
	}

	ps, err := newPasswordSource(env, o.passwordFile, o.passwordStdin)
	if err != nil {
		return err
	}
	pw, err := ps.read(true, "Password: ", "Confirm password: ")
	if err != nil {
		return err
	}
	defer wipePassword(pw)
	if hint := passwordStrengthHint(pw); hint != "" && !o.quiet && ps.from == "prompt" {
		fmt.Fprintln(env.Stderr, hint)
	}

	if !o.quiet && !o.json {
		fmt.Fprintf(env.Stderr, "Encrypting %s (%s) ...\n", filepath.Base(input), humanSize(st.Size()))
	}
	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()

	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("cannot create temporary file: %w", err)
	}
	defer af.Abort()

	recName := c2.recoveryName
	if recName == "" {
		recName = filepath.Base(output)
	}

	prog := newProgress(env, o)
	res, err := vault.Encrypt(&ctxReader{env.Ctx, in}, &ctxWriter{env.Ctx, af.File()}, pw, vault.EncryptOptions{
		Profile:      profile,
		ChunkSize:    chunkSize,
		Meta:         vault.Meta{Name: filepath.Base(input), Size: st.Size(), MTime: st.ModTime().Unix()},
		Recovery:     c2.recovery,
		RecoveryDir:  recDir,
		RecoveryName: recName,
		Progress:     prog.update,
	})
	if err != nil {
		return err
	}
	defer res.Wipe()
	_ = in.Close()
	prog.finish()
	if err := af.Commit(output, o.force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return &codedError{code: ExitConflict, err: err}
		}
		return fmt.Errorf("cannot write output: %w", err)
	}
	if o.rm {
		if err := os.Remove(input); err != nil && !o.quiet {
			fmt.Fprintf(env.Stderr, "warning: could not remove %s: %v\n", input, err)
		}
	}
	outStat, _ := os.Stat(output)
	var outSize int64
	if outStat != nil {
		outSize = outStat.Size()
	}
	if o.json {
		out := map[string]any{
			"ok":                 true,
			"command":            "encrypt2",
			"format":             "CBX2",
			"input":              input,
			"output":             output,
			"plain_size":         res.Meta.Size,
			"file_size":          outSize,
			"chunk_size":         chunkSize,
			"kdf":                profile.Name,
			"argon_time":         profile.Time,
			"argon_mem":          profile.MemKiB,
			"argon_par":          profile.Parallel,
			"file_id":            hex.EncodeToString(res.Header.FileID[:]),
			"recovery":           res.HasRecovery,
			"recovery_key":       nil,
			"recovery_file":      nil,
			"recovery_persisted": false,
			"removed":            o.rm,
		}
		if res.HasRecovery {
			// The JSON includes the recovery key once so a caller that captures
			// stdout can store it; the key is also on disk in recovery_file.
			out["recovery_key"] = res.RecoveryKey.String()
			out["recovery_file"] = res.RecoveryFile
			out["recovery_persisted"] = true
		}
		return writeJSON(env.Stdout, out)
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "Encrypted: %s -> %s (%s)\n", filepath.Base(input), output, humanSize(outSize))
		if res.HasRecovery {
			fmt.Fprintf(env.Stdout, "Recovery key (store it separately from the encrypted file):\n  %s\n", res.RecoveryKey.String())
			fmt.Fprintf(env.Stdout, "Recovery record: %s\n", res.RecoveryFile)
			fmt.Fprintln(env.Stderr, "note: anyone who gets BOTH the encrypted file and the recovery record can read the data; keep them apart.")
		} else {
			fmt.Fprintln(env.Stderr, "warning: no recovery key was created; if you lose the password the file cannot be recovered")
		}
	}
	return nil
}

func cmdRecoverInfo(env *Env, args []string) error {
	fs := flag.NewFlagSet("recover-info", flag.ContinueOnError)
	cf := newCommonFlags(fs, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("recover-info expects exactly one recovery record file")
	}
	o := cf.common()
	rec, key, err := recovery.Load(pos[0])
	if err != nil {
		return err
	}
	defer key.Wipe()
	if o.json {
		return writeJSON(env.Stdout, map[string]any{
			"ok":           true,
			"format":       recovery.RecordFormat,
			"version":      recovery.RecordVersion,
			"recovery_key": key.String(),
			"file_id":      rec.FileID,
			"file_name":    rec.FileName,
			"created":      rec.Created,
			"note":         rec.Note,
		})
	}
	if !o.quiet {
		w := env.Stdout
		fmt.Fprintf(w, "Recovery key: %s\n", key.String())
		fmt.Fprintf(w, "File ID:      %s\n", rec.FileID)
		if rec.FileName != "" {
			fmt.Fprintf(w, "File name:    %s\n", rec.FileName)
		}
		if rec.Created != "" {
			fmt.Fprintf(w, "Created:      %s\n", rec.Created)
		}
		fmt.Fprintln(w, "Keep this key secret: anyone with it and the encrypted file can read the data.")
	}
	return nil
}

func cmdDecrypt2(env *Env, args []string) error {
	fs := flag.NewFlagSet("decrypt2", flag.ContinueOnError)
	cf, c2 := newCBX2Flags(fs, true, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("decrypt2 expects exactly one .cbx2 file")
	}
	c2.apply(cf)
	o := c2.commonOpts
	input := pos[0]
	st, err := os.Stat(input)
	if err != nil {
		return fmt.Errorf("cannot read input: %w", err)
	}
	if st.IsDir() {
		return usageErr("%q is a directory", input)
	}
	output := o.out
	if output == "" {
		output = defaultDecryptOutput(input)
	}
	if fileio.SamePath(input, output) {
		return usageErr("output path must differ from input path")
	}
	if _, err := os.Stat(output); err == nil && !o.force {
		return &codedError{code: ExitConflict, err: fmt.Errorf("output file %q already exists (use --force to overwrite)", output)}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check output path: %w", err)
	}
	if dir := filepath.Dir(output); dir != "" {
		if d, derr := os.Stat(dir); derr != nil || !d.IsDir() {
			return fmt.Errorf("output directory %q does not exist", dir)
		}
	}

	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()

	reader, via, err := readPasswordOrRecovery(env, o, c2.recoveryFile, input, in, st.Size(), true)
	if err != nil {
		return err
	}

	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("cannot create temporary file: %w", err)
	}
	defer af.Abort()
	prog := newProgress(env, o)
	if err := decryptReader(env, reader, af, prog); err != nil {
		return err
	}
	_ = in.Close()
	prog.finish()
	if err := af.Commit(output, o.force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return &codedError{code: ExitConflict, err: err}
		}
		return fmt.Errorf("cannot write output: %w", err)
	}
	meta := reader.Meta()
	if meta.MTime > 0 {
		mt := time.Unix(meta.MTime, 0)
		_ = os.Chtimes(output, mt, mt)
	}
	if o.rm {
		if err := os.Remove(input); err != nil && !o.quiet {
			fmt.Fprintf(env.Stderr, "warning: could not remove %s: %v\n", input, err)
		}
	}
	if o.json {
		return writeJSON(env.Stdout, map[string]any{
			"ok":            true,
			"command":       "decrypt2",
			"format":        "CBX2",
			"input":         input,
			"output":        output,
			"original_name": meta.Name,
			"size":          meta.Size,
			"unlocked_with": via,
			"removed":       o.rm,
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "Decrypted: %s -> %s (%s)\n", filepath.Base(input), output, humanSize(meta.Size))
		if via == "recovery" {
			fmt.Fprintf(env.Stdout, "Unlocked with recovery file: %s\n", c2.recoveryFile)
		}
		if meta.Name != "" && meta.Name != filepath.Base(output) {
			fmt.Fprintf(env.Stdout, "Original name: %s\n", meta.Name)
		}
	}
	return nil
}

func decryptReader(env *Env, r *vault.Reader, w io.Writer, prog *progressPrinter) error {
	buf := make([]byte, 1<<20)
	var done int64
	total := r.Size()
	if prog != nil {
		prog.update(0, total)
	}
	off := int64(0)
	for off < total {
		if env.cancelled() {
			return env.Ctx.Err()
		}
		n, err := r.ReadAt(buf, off)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			off += int64(n)
			done += int64(n)
			if prog != nil {
				prog.update(done, total)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type inspect2Output struct {
	OK            bool     `json:"ok"`
	Format        string   `json:"format"`
	Version       int      `json:"version"`
	KDF           string   `json:"kdf"`
	AEAD          string   `json:"aead"`
	Profile       string   `json:"profile"`
	ArgonTime     uint32   `json:"argon_time"`
	ArgonMemKiB   uint32   `json:"argon_mem_kib"`
	ArgonPar      uint8    `json:"argon_parallelism"`
	ChunkSize     uint32   `json:"chunk_size"`
	MetaLen       uint32   `json:"meta_len"`
	FileID        string   `json:"file_id"`
	PlainSize     uint64   `json:"plain_size"`
	FileSize      int64    `json:"file_size"`
	Chunks        uint64   `json:"chunks"`
	Slots         int      `json:"slots"`
	SlotTypes     []string `json:"slot_types"`
	RecoverySlot  bool     `json:"recovery_slot"`
	EncryptedMeta *struct {
		Name  string `json:"name"`
		Size  int64  `json:"size"`
		MTime int64  `json:"mtime,omitempty"`
	} `json:"metadata,omitempty"`
}

func cmdInspect2(env *Env, args []string) error {
	fs := flag.NewFlagSet("inspect2", flag.ContinueOnError)
	cf, c2 := newCBX2Flags(fs, false, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("inspect2 expects exactly one .cbx2 file")
	}
	c2.apply(cf)
	o := c2.commonOpts
	input := pos[0]
	st, err := os.Stat(input)
	if err != nil {
		return fmt.Errorf("cannot read input: %w", err)
	}
	if st.IsDir() {
		return usageErr("%q is a directory", input)
	}
	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()
	h, err := vault.InspectHeader(in)
	if err != nil {
		return err
	}
	layout, err := h.Layout()
	if err != nil {
		return err
	}
	_, _, hasRec := h.FindSlot(format.SlotTypeRecovery)
	out := inspect2Output{
		OK:           true,
		Format:       "CBX2",
		Version:      int(h.Version),
		KDF:          "argon2id",
		AEAD:         "aes-256-gcm",
		Profile:      h.ProfileFromHeader(),
		ArgonTime:    h.ArgonTime,
		ArgonMemKiB:  h.ArgonMem,
		ArgonPar:     h.ArgonPar,
		ChunkSize:    h.ChunkSize,
		MetaLen:      h.MetaLen,
		FileID:       hex.EncodeToString(h.FileID[:]),
		PlainSize:    h.PlainSize,
		FileSize:     st.Size(),
		Chunks:       layout.ChunkCount,
		Slots:        int(h.SlotCount),
		SlotTypes:    h.SlotNames(),
		RecoverySlot: hasRec,
	}
	wantMeta := o.passwordFile != "" || o.passwordStdin || c2.recoveryFile != ""
	if wantMeta {
		reader, _, rerr := readPasswordOrRecovery(env, o, c2.recoveryFile, input, in, st.Size(), false)
		if rerr != nil {
			return rerr
		}
		meta := reader.Meta()
		out.EncryptedMeta = &struct {
			Name  string `json:"name"`
			Size  int64  `json:"size"`
			MTime int64  `json:"mtime,omitempty"`
		}{Name: meta.Name, Size: meta.Size, MTime: meta.MTime}
	}
	if o.json {
		return writeJSON(env.Stdout, out)
	}
	if o.quiet {
		return nil
	}
	w := env.Stdout
	fmt.Fprintf(w, "Format:        CBX%d\n", format.Version)
	fmt.Fprintf(w, "File size:     %d bytes\n", out.FileSize)
	fmt.Fprintf(w, "KDF:           %s (t=%d, m=%d KiB, p=%d, profile=%s)\n", out.KDF, out.ArgonTime, out.ArgonMemKiB, out.ArgonPar, out.Profile)
	fmt.Fprintf(w, "AEAD:          %s\n", out.AEAD)
	fmt.Fprintf(w, "Chunk size:    %d bytes\n", out.ChunkSize)
	fmt.Fprintf(w, "Plain size:    %d bytes\n", out.PlainSize)
	fmt.Fprintf(w, "Chunks:        %d\n", out.Chunks)
	fmt.Fprintf(w, "File ID:       %s\n", out.FileID)
	fmt.Fprintf(w, "Key slots:     %d (%s)\n", out.Slots, strings.Join(out.SlotTypes, ", "))
	if out.EncryptedMeta != nil {
		fmt.Fprintln(w, "Encrypted metadata:")
		fmt.Fprintf(w, "  Name:  %s\n", out.EncryptedMeta.Name)
		fmt.Fprintf(w, "  Size:  %d bytes\n", out.EncryptedMeta.Size)
		if out.EncryptedMeta.MTime > 0 {
			fmt.Fprintf(w, "  MTime: %s\n", time.Unix(out.EncryptedMeta.MTime, 0).Format(time.RFC3339))
		}
	}
	return nil
}

func cmdVerify2(env *Env, args []string) error {
	fs := flag.NewFlagSet("verify2", flag.ContinueOnError)
	cf, c2 := newCBX2Flags(fs, false, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("verify2 expects exactly one .cbx2 file")
	}
	c2.apply(cf)
	o := c2.commonOpts
	input := pos[0]
	st, err := os.Stat(input)
	if err != nil {
		return fmt.Errorf("cannot read input: %w", err)
	}
	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()
	reader, _, err := readPasswordOrRecovery(env, o, c2.recoveryFile, input, in, st.Size(), true)
	if err != nil {
		return err
	}
	if err := reader.Verify(); err != nil {
		return err
	}
	meta := reader.Meta()
	if o.json {
		return writeJSON(env.Stdout, map[string]any{
			"ok":            true,
			"command":       "verify2",
			"format":        "CBX2",
			"input":         input,
			"original_name": meta.Name,
			"size":          meta.Size,
			"chunks":        reader.ChunkCount(),
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "OK: %s is intact (%d bytes of plaintext, %d chunks)\n", filepath.Base(input), meta.Size, reader.ChunkCount())
	}
	return nil
}
