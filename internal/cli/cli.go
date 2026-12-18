// Package cli implements the cbx command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"cbx/internal/cbx1/format"
	"cbx/internal/cbx1/vault"
	cbx2format "cbx/internal/cbx2/format"
	cbx2vault "cbx/internal/cbx2/vault"
)

const (
	AppName    = "cbx"
	AppVersion = "0.1.0"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitAuth     = 3
	ExitConflict = 4
)

// Env bundles the process I/O so commands can be tested.
type Env struct {
	Ctx    context.Context
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// IsTTY reports whether stdin is an interactive terminal.
	IsTTY func() bool
	// StderrTTY reports whether stderr is an interactive terminal.
	StderrTTY func() bool
}

type codedError struct {
	code int
	err  error
}

func (e *codedError) Error() string { return e.err.Error() }
func (e *codedError) Unwrap() error { return e.err }

func usageErr(formatStr string, a ...any) error {
	return &codedError{code: ExitUsage, err: fmt.Errorf(formatStr, a...)}
}

func fail(code int, err error) error { return &codedError{code: code, err: err} }

// exitCodeFor maps an error to the documented exit codes.
func exitCodeFor(err error) int {
	var ce *codedError
	if errors.As(err, &ce) {
		return ce.code
	}
	switch {
	case errors.Is(err, vault.ErrAuth), errors.Is(err, format.ErrFormat),
		errors.Is(err, cbx2vault.ErrAuth), errors.Is(err, cbx2format.ErrFormat):
		return ExitAuth
	case errors.Is(err, context.Canceled):
		return ExitConflict
	}
	return ExitError
}

// Main runs the CLI against the real process environment.
func Main(args []string, ctx context.Context) int {
	env := &Env{
		Ctx:       ctx,
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		IsTTY:     func() bool { return isTerminal(os.Stdin) },
		StderrTTY: func() bool { return isTerminal(os.Stderr) },
	}
	return Run(args, env)
}

// Run executes a command and returns the exit code.
func Run(args []string, env *Env) int {
	err := run(args, env)
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(env.Stderr, "cbx: interrupted")
		return ExitConflict
	}
	msg := err.Error()
	// Avoid doubled "flag provided" prefixes from the standard flag package.
	fmt.Fprintf(env.Stderr, "cbx: %s\n", msg)
	code := exitCodeFor(err)
	if code == ExitUsage {
		fmt.Fprintln(env.Stderr, "Run 'cbx help' for usage.")
	}
	return code
}

func run(args []string, env *Env) error {
	if env.Ctx == nil {
		env.Ctx = context.Background()
	}
	if len(args) == 0 {
		printHelp(env.Stderr)
		return &codedError{code: ExitUsage, err: errors.New("missing command")}
	}
	cmd := args[0]
	rest := args[1:]
	switch cmd {
	case "help", "-h", "--help", "/?":
		printHelp(env.Stdout)
		return nil
	case "version", "--version", "-v":
		fmt.Fprintf(env.Stdout, "%s %s (default format CBX%d; legacy CBX%d supported)\n", AppName, AppVersion, cbx2format.Version, format.Version)
		return nil
	case "encrypt":
		return cmdEncrypt(env, rest)
	case "decrypt":
		return cmdDecrypt(env, rest)
	case "encrypt2":
		return cmdEncrypt2(env, rest)
	case "decrypt2":
		return cmdDecrypt2(env, rest)
	case "recover":
		return cmdRecover2(env, rest)
	case "recover-info":
		return cmdRecoverInfo(env, rest)
	case "inspect":
		return cmdInspect(env, rest)
	case "inspect2":
		return cmdInspect2(env, rest)
	case "verify":
		return cmdVerify(env, rest)
	case "verify2":
		return cmdVerify2(env, rest)
	default:
		printHelp(env.Stderr)
		return usageErr("unknown command %q", cmd)
	}
}

func printHelp(w io.Writer) {
	fmt.Fprintf(w, `%s %s - authenticated file encryption (default CBX%d, legacy CBX%d)

CBX2 commands (default, with recovery key):
  cbx encrypt2 <file> [options]      Encrypt to <file>.cbx2; the recovery key is persisted
                                     (fsynced) to the recovery directory before any data chunk
  cbx decrypt2 <file.cbx2> [options] Decrypt with password, or automatically fall back to
                                     the persisted recovery record if the password is lost
  cbx recover  <file.cbx2> [options] Decrypt using a recovery key: discovers the record in
                                     the recovery directory, or pass --recovery-file <p>
  cbx recover-info <record>          Print the recovery key stored in a recovery record
  cbx inspect2 <file.cbx2> [options] Show public header; with password, hidden metadata
  cbx verify2  <file.cbx2> [options] Verify the container without writing output

CBX1 commands (legacy, XChaCha20-Poly1305 streaming):
  cbx encrypt <file> [options]       Encrypt to <file>.cbx
  cbx decrypt <file.cbx> [options]
  cbx inspect <file.cbx> [options]
  cbx verify  <file.cbx> [options]
  cbx version

Options:
  -o, --out <path>          Output path
      --force               Overwrite an existing output file
      --rm                  Delete the source file after success
      --kdf <name>          Encrypt only: "standard" (default) or "strong"
      --chunk-size <size>   Encrypt only: CBX2 default 1M, CBX1 default 4M (64 KiB .. 64 MiB)
      --recovery            CBX2 encrypt: create a recovery key (default true)
      --recovery-dir <dir>  CBX2 encrypt: directory for the recovery record
                            (default $CBX_RECOVERY_DIR or ~/.cbx/recovery)
      --recovery-file <p>   CBX2 decrypt/inspect/verify/recover: use this record/key file
      --password-stdin      Read the password from stdin (trailing newline stripped)
      --password-file <p>   Read the password from the first line of a file
      --json                Machine-readable output
      --quiet               Suppress progress and informational output

Recovery:
  encrypt2 creates a 256-bit recovery key and persists it, fsynced, to a *.recovery.json
  record in the recovery directory (by default ~/.cbx/recovery, NOT the encrypted
  file's folder, so the key never shares a synced folder with the ciphertext). The
  record is on disk before any plaintext chunk is encrypted; if it cannot be written,
  encryption aborts. The key decrypts only the file with the matching file_id.
  A printed recovery key is shown once on stdout. If the password is lost, run
  "cbx recover <file>" (or "cbx decrypt2 <file>" and enter the wrong password) to
  unlock with the persisted record. Keep a copy separate from the encrypted file,
  e.g. in a password manager or on an offline USB drive. Losing the password, the
  recovery record, and the printed key makes the data unrecoverable.

Exit codes:
  0 success | 1 I/O or internal error | 2 usage error
  3 wrong password or corrupted file | 4 refused (output exists) or cancelled

Security:
  The password is never accepted as a command-line argument. Interactive runs
  prompt on the terminal with echo disabled.
`, AppName, AppVersion, cbx2format.Version, format.Version)
}

// parseFlags parses flags interspersed with positional arguments and returns
// the positional arguments. The standard flag package stops at the first
// non-flag argument, so parsing is advanced manually.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	// Everything after a bare "--" is positional.
	for i, a := range args {
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			args = args[:i]
			break
		}
	}
	fs.SetOutput(io.Discard)
	for {
		if err := fs.Parse(args); err != nil {
			return nil, &codedError{code: ExitUsage, err: cleanFlagErr(err)}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// cleanFlagErr rewrites the standard library's "flag provided but not defined"
// message into something friendlier.
func cleanFlagErr(err error) error {
	msg := err.Error()
	if strings.HasPrefix(msg, "flag provided but not defined: ") {
		return fmt.Errorf("unknown option %s", strings.TrimPrefix(msg, "flag provided but not defined: "))
	}
	return err
}

// stringFlag registers a string flag with both a short name and a long name.
func stringFlag(fs *flag.FlagSet, short, long, def, usage string) *string {
	v := def
	fs.StringVar(&v, long, def, usage)
	if short != "" {
		fs.StringVar(&v, short, def, usage)
	}
	return &v
}

func boolFlag(fs *flag.FlagSet, names []string, usage string) *bool {
	var v bool
	for _, n := range names {
		fs.BoolVar(&v, n, false, usage)
	}
	return &v
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (e *Env) cancelled() bool {
	select {
	case <-e.Ctx.Done():
		return true
	default:
		return false
	}
}
