package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func isTerminal(f any) bool {
	if f, ok := f.(*os.File); ok {
		return term.IsTerminal(int(f.Fd()))
	}
	return false
}

// readTerminalPassword reads a password from the terminal with echo disabled.
// The prompt is written to stderr so stdout stays machine-readable.
func readTerminalPassword(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return pw, nil
}

// passwordSource describes where the password comes from.
type passwordSource struct {
	env    *Env
	from   string // "prompt", "stdin" or "file"
	path   string
	reader *bufio.Reader // non-terminal reading
}

func newPasswordSource(env *Env, passwordFile string, useStdin bool) (*passwordSource, error) {
	if useStdin && passwordFile != "" {
		return nil, usageErr("--password-stdin and --password-file are mutually exclusive")
	}
	if passwordFile != "" {
		return &passwordSource{env: env, from: "file", path: passwordFile}, nil
	}
	if useStdin {
		return &passwordSource{env: env, from: "stdin", reader: bufio.NewReader(env.Stdin)}, nil
	}
	if env.IsTTY == nil || !env.IsTTY() {
		return nil, usageErr("no terminal available for password prompt; use --password-stdin or --password-file")
	}
	return &passwordSource{env: env, from: "prompt"}, nil
}

// stripNewline removes one trailing "\n" or "\r\n".
func stripNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
		if len(b) > 0 && b[len(b)-1] == '\r' {
			b = b[:len(b)-1]
		}
	}
	return b
}

func readFirstLine(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return nil, errors.New("password input is empty")
	}
	return stripNewline(line), nil
}

// read returns the password bytes. In prompt mode, confirm controls whether a
// second entry must match; empty passwords are rejected.
func (p *passwordSource) read(confirm bool, firstPrompt, secondPrompt string) ([]byte, error) {
	switch p.from {
	case "prompt":
		pw, err := readTerminalPassword(firstPrompt)
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			return nil, usageErr("password must not be empty")
		}
		if confirm {
			pw2, err := readTerminalPassword(secondPrompt)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(pw, pw2) {
				for i := range pw2 {
					pw2[i] = 0
				}
				return nil, usageErr("passwords do not match")
			}
			for i := range pw2 {
				pw2[i] = 0
			}
		}
		return pw, nil
	case "stdin":
		line, err := p.reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(line) == 0 {
			return nil, usageErr("password stdin is empty")
		}
		pw := stripNewline(line)
		if len(pw) == 0 {
			return nil, usageErr("password must not be empty")
		}
		return pw, nil
	case "file":
		f, err := os.Open(p.path)
		if err != nil {
			return nil, fmt.Errorf("cannot read password file: %w", err)
		}
		defer f.Close()
		pw, err := readFirstLine(f)
		if err != nil {
			return nil, fmt.Errorf("password file: %w", err)
		}
		if len(pw) == 0 {
			return nil, usageErr("password file is empty")
		}
		return pw, nil
	}
	return nil, errors.New("invalid password source")
}

// sourceLabel describes the password source for JSON output (no secrets).
func (p *passwordSource) sourceLabel() string {
	switch p.from {
	case "prompt":
		return "interactive"
	case "stdin":
		return "stdin"
	default:
		return "file"
	}
}

// wipePassword zeroes a password slice.
func wipePassword(pw []byte) {
	for i := range pw {
		pw[i] = 0
	}
}

// passwordStrengthWarning gives a non-blocking hint for weak passphrases.
func passwordStrengthHint(pw []byte) string {
	s := strings.TrimSpace(string(pw))
	if len([]rune(s)) < 12 {
		return "warning: password is shorter than 12 characters; use a longer passphrase"
	}
	return ""
}
