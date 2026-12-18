package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"cbx/internal/cbx1/format"
	"cbx/internal/cbx1/vault"
	"cbx/internal/fileio"
)

// commonOpts are flags shared by every file command.
type commonOpts struct {
	out           string
	force         bool
	rm            bool
	passwordFile  string
	passwordStdin bool
	json          bool
	quiet         bool
}

// bind copies parsed flag values into the struct (the flags write into
// separate variables, so this is done manually at the end).
type commonFlags struct {
	out, passwordFile        *string
	force, rm, passwordStdin *bool
	jsonOut, quiet           *bool
}

func newCommonFlags(fs *flag.FlagSet, withRM bool) *commonFlags {
	c := &commonFlags{}
	c.out = stringFlag(fs, "o", "out", "", "output path")
	c.force = boolFlag(fs, []string{"force"}, "overwrite existing output")
	if withRM {
		c.rm = boolFlag(fs, []string{"rm"}, "delete the source file after success")
	} else {
		c.rm = new(bool)
	}
	c.passwordFile = stringFlag(fs, "", "password-file", "", "read password from first line of file")
	c.passwordStdin = boolFlag(fs, []string{"password-stdin"}, "read password from stdin")
	c.jsonOut = boolFlag(fs, []string{"json"}, "machine-readable output")
	c.quiet = boolFlag(fs, []string{"quiet", "q"}, "suppress informational output")
	return c
}

func (c *commonFlags) common() commonOpts {
	return commonOpts{
		out: *c.out, force: *c.force, rm: *c.rm,
		passwordFile: *c.passwordFile, passwordStdin: *c.passwordStdin,
		json: *c.jsonOut, quiet: *c.quiet,
	}
}

func parseSize(s string) (uint32, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0, errors.New("empty size")
	}
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "K") || strings.HasSuffix(s, "KB") || strings.HasSuffix(s, "KIB"):
		mult = 1 << 10
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "KIB"), "KB"), "K")
	case strings.HasSuffix(s, "M") || strings.HasSuffix(s, "MB") || strings.HasSuffix(s, "MIB"):
		mult = 1 << 20
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "MIB"), "MB"), "M")
	case strings.HasSuffix(s, "G") || strings.HasSuffix(s, "GB") || strings.HasSuffix(s, "GIB"):
		mult = 1 << 30
		s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "GIB"), "GB"), "G")
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	v := n * mult
	if v < format.MinChunkSize || v > format.MaxChunkSize {
		return 0, fmt.Errorf("chunk size must be between 64K and 64M")
	}
	return uint32(v), nil
}

// ctxReader aborts reads once the context is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	select {
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	default:
	}
	n, err := c.r.Read(p)
	if err == nil {
		select {
		case <-c.ctx.Done():
			return n, c.ctx.Err()
		default:
		}
	}
	return n, err
}

// ctxWriter wraps a writer with cancellation checks.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c *ctxWriter) Write(p []byte) (int, error) {
	select {
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	default:
	}
	return c.w.Write(p)
}

// Seek lets ctxWriter satisfy io.WriteSeeker when the wrapped writer does.
func (c *ctxWriter) Seek(offset int64, whence int) (int64, error) {
	s, ok := c.w.(io.Seeker)
	if !ok {
		return 0, errors.New("writer is not seekable")
	}
	return s.Seek(offset, whence)
}

// progressPrinter renders a single-line percentage to a terminal.
type progressPrinter struct {
	w       io.Writer
	enabled bool
	last    int
}

func newProgress(env *Env, o commonOpts) *progressPrinter {
	enabled := !o.quiet && !o.json && env.StderrTTY != nil && env.StderrTTY()
	return &progressPrinter{w: env.Stderr, enabled: enabled, last: -1}
}

func (p *progressPrinter) update(done, total int64) {
	if !p.enabled {
		return
	}
	var pct int
	if total <= 0 {
		pct = 100
	} else {
		pct = int(done * 100 / total)
		if pct > 100 {
			pct = 100
		}
	}
	if pct == p.last {
		return
	}
	p.last = pct
	fmt.Fprintf(p.w, "\r  %3d%%", pct)
}

func (p *progressPrinter) finish() {
	if p.enabled && p.last >= 0 {
		fmt.Fprintln(p.w)
	}
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func cmdEncrypt(env *Env, args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	cf := newCommonFlags(fs, true)
	kdfName := stringFlag(fs, "", "kdf", "standard", `KDF profile: "standard" or "strong"`)
	chunkStr := stringFlag(fs, "", "chunk-size", "4M", "plaintext chunk size (64K..64M)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("encrypt expects exactly one input file")
	}
	o := cf.common()
	profile, err := format.LookupProfile(*kdfName)
	if err != nil {
		return usageErr("%v", err)
	}
	chunkSize := uint32(format.DefaultChunkSz)
	if *chunkStr != "" {
		chunkSize, err = parseSize(*chunkStr)
		if err != nil {
			return usageErr("%v", err)
		}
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
		output = input + ".cbx"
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

	prog := newProgress(env, o)
	meta, err := vault.EncryptStream(&ctxReader{env.Ctx, in}, &ctxWriter{env.Ctx, af}, pw, vault.EncryptOptions{
		Profile:   profile,
		ChunkSize: chunkSize,
		Meta:      vault.Meta{Name: filepath.Base(input), Size: st.Size(), MTime: st.ModTime().Unix()},
		Progress:  prog.update,
	})
	if err != nil {
		return err
	}
	// Close the source before committing/removing: Windows refuses to delete
	// a file that still has an open handle.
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
		return writeJSON(env.Stdout, map[string]any{
			"ok":         true,
			"command":    "encrypt",
			"input":      input,
			"output":     output,
			"plain_size": meta.Size,
			"file_size":  outSize,
			"chunk_size": chunkSize,
			"kdf":        profile.Name,
			"argon_time": profile.Time,
			"argon_mem":  profile.MemKiB,
			"argon_par":  profile.Parallel,
			"removed":    o.rm,
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "Encrypted: %s -> %s (%s)\n", filepath.Base(input), output, humanSize(outSize))
	}
	return nil
}

func defaultDecryptOutput(input string) string {
	ext := filepath.Ext(input)
	if strings.EqualFold(ext, ".cbx") || strings.EqualFold(ext, ".cbx2") {
		base := input[:len(input)-len(ext)]
		if base != "" && base != "." && base != "/" && base != "\\" {
			return base
		}
	}
	return input + ".dec"
}

func cmdDecrypt(env *Env, args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	cf := newCommonFlags(fs, true)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("decrypt expects exactly one .cbx file")
	}
	o := cf.common()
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
		output = defaultDecryptOutput(input)
	}
	// Resolve metadata first so a successful decryption can restore mtime.
	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()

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

	ps, err := newPasswordSource(env, o.passwordFile, o.passwordStdin)
	if err != nil {
		return err
	}
	pw, err := ps.read(false, "Password: ", "")
	if err != nil {
		return err
	}
	defer wipePassword(pw)

	if !o.quiet && !o.json {
		fmt.Fprintf(env.Stderr, "Decrypting %s ...\n", filepath.Base(input))
	}
	af, err := fileio.NewAtomic(filepath.Dir(output))
	if err != nil {
		return fmt.Errorf("cannot create temporary file: %w", err)
	}
	defer af.Abort()

	prog := newProgress(env, o)
	meta, err := vault.DecryptStream(&ctxReader{env.Ctx, in}, &ctxWriter{env.Ctx, af}, pw, vault.DecryptOptions{Progress: prog.update})
	if err != nil {
		return err
	}
	// Close the source before committing/removing (Windows locks open files).
	_ = in.Close()
	prog.finish()
	if err := af.Commit(output, o.force); err != nil {
		if errors.Is(err, fileio.ErrOutputExists) {
			return &codedError{code: ExitConflict, err: err}
		}
		return fmt.Errorf("cannot write output: %w", err)
	}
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
			"command":       "decrypt",
			"input":         input,
			"output":        output,
			"original_name": meta.Name,
			"size":          meta.Size,
			"removed":       o.rm,
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "Decrypted: %s -> %s (%s)\n", filepath.Base(input), output, humanSize(meta.Size))
		if meta.Name != "" && meta.Name != filepath.Base(output) {
			fmt.Fprintf(env.Stdout, "Original name: %s\n", meta.Name)
		}
	}
	return nil
}

type inspectOutput struct {
	OK            bool   `json:"ok"`
	Format        string `json:"format"`
	Version       int    `json:"version"`
	KDF           string `json:"kdf"`
	AEAD          string `json:"aead"`
	Profile       string `json:"profile"`
	ArgonTime     uint32 `json:"argon_time"`
	ArgonMemKiB   uint32 `json:"argon_mem_kib"`
	ArgonPar      uint8  `json:"argon_parallelism"`
	ChunkSize     uint32 `json:"chunk_size"`
	MetaLen       uint32 `json:"meta_len"`
	FileSize      int64  `json:"file_size"`
	Chunks        int64  `json:"chunks,omitempty"`
	EncryptedMeta *struct {
		Name  string `json:"name"`
		Size  int64  `json:"size"`
		MTime int64  `json:"mtime,omitempty"`
	} `json:"metadata,omitempty"`
}

func cmdInspect(env *Env, args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	cf := newCommonFlags(fs, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("inspect expects exactly one .cbx file")
	}
	o := cf.common()
	_ = o.force
	_ = o.rm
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
	out := inspectOutput{
		OK:          true,
		Format:      "CBX1",
		Version:     int(h.Version),
		KDF:         "argon2id",
		AEAD:        "xchacha20-poly1305",
		Profile:     h.ProfileFromHeader(),
		ArgonTime:   h.ArgonTime,
		ArgonMemKiB: h.ArgonMem,
		ArgonPar:    h.ArgonPar,
		ChunkSize:   h.ChunkSize,
		MetaLen:     h.MetaLen,
		FileSize:    st.Size(),
	}
	overhead := int64(format.HeaderSize) + int64(format.MetaNonceSize) + int64(h.MetaLen)
	if dataLen := st.Size() - overhead; dataLen >= format.TagSize {
		out.Chunks = (dataLen + int64(h.ChunkSize) - 1) / int64(h.ChunkSize)
	}

	// Decrypt metadata only when the caller explicitly supplied a password source.
	wantMeta := o.passwordFile != "" || o.passwordStdin
	if wantMeta {
		ps, perr := newPasswordSource(env, o.passwordFile, o.passwordStdin)
		if perr != nil {
			return perr
		}
		pw, perr := ps.read(false, "Password: ", "")
		if perr != nil {
			return perr
		}
		defer wipePassword(pw)
		if _, err := in.Seek(0, io.SeekStart); err != nil {
			return err
		}
		meta, _, merr := vault.DecryptMeta(in, pw)
		if merr != nil {
			return merr
		}
		out.EncryptedMeta = &struct {
			Name  string `json:"name"`
			Size  int64  `json:"size"`
			MTime int64  `json:"mtime,omitempty"`
		}{Name: meta.Name, Size: meta.Size, MTime: meta.MTime}
	}

	if o.json {
		return writeJSON(env.Stdout, out)
	}
	w := env.Stdout
	if o.quiet {
		return nil
	}
	fmt.Fprintf(w, "Format:        CBX%d\n", out.Version)
	fmt.Fprintf(w, "File size:     %d bytes\n", out.FileSize)
	fmt.Fprintf(w, "KDF:           %s (t=%d, m=%d KiB, p=%d, profile=%s)\n", out.KDF, out.ArgonTime, out.ArgonMemKiB, out.ArgonPar, out.Profile)
	fmt.Fprintf(w, "AEAD:          %s\n", out.AEAD)
	fmt.Fprintf(w, "Chunk size:    %d bytes\n", out.ChunkSize)
	fmt.Fprintf(w, "Metadata len:  %d bytes\n", out.MetaLen)
	if out.Chunks > 0 {
		fmt.Fprintf(w, "Chunks:        %d\n", out.Chunks)
	}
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

func cmdVerify(env *Env, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	cf := newCommonFlags(fs, false)
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErr("verify expects exactly one .cbx file")
	}
	o := cf.common()
	input := pos[0]
	in, err := os.Open(input)
	if err != nil {
		return fmt.Errorf("cannot open input: %w", err)
	}
	defer in.Close()
	ps, err := newPasswordSource(env, o.passwordFile, o.passwordStdin)
	if err != nil {
		return err
	}
	pw, err := ps.read(false, "Password: ", "")
	if err != nil {
		return err
	}
	defer wipePassword(pw)

	prog := newProgress(env, o)
	meta, err := vault.DecryptStream(&ctxReader{env.Ctx, in}, &ctxWriter{env.Ctx, io.Discard}, pw, vault.DecryptOptions{Progress: prog.update})
	if err != nil {
		return err
	}
	prog.finish()
	if o.json {
		return writeJSON(env.Stdout, map[string]any{
			"ok":            true,
			"command":       "verify",
			"input":         input,
			"original_name": meta.Name,
			"size":          meta.Size,
		})
	}
	if !o.quiet {
		fmt.Fprintf(env.Stdout, "OK: %s is intact (%d bytes of plaintext)\n", filepath.Base(input), meta.Size)
	}
	return nil
}
