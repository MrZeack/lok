package reveal

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	// ErrNonInteractive is returned when reveal is attempted without an interactive TTY.
	ErrNonInteractive = errors.New("reveal requires an interactive terminal (TTY) and cannot be run non-interactively")

	// ErrDisabled is returned when reveal is blocked by environment policy (LOK_NO_REVEAL).
	ErrDisabled = errors.New("reveal is disabled by LOK_NO_REVEAL policy")

	// ErrAborted is returned when the user declines or fails any confirmation step.
	ErrAborted = errors.New("reveal aborted")

	// ErrPresenceUnavailable is returned when the OS confirmation dialog cannot be shown.
	ErrPresenceUnavailable = errors.New("reveal requires a native OS confirmation dialog, which is unavailable")
)

// Options configures the double-confirmation reveal workflow.
type Options struct {
	Key       string
	Source    string
	In        io.Reader
	PromptOut io.Writer
	IsTTY     bool
	Disabled  bool
	Rand      io.Reader
	// Presence asks for approval outside the terminal (see OSPresence); nil fails closed.
	Presence func(key, source string) error
}

// Confirm enforces interactive TTY detection, two terminal confirmations and a final
// approval in a native OS dialog before allowing plaintext reveal of a secret.
// DEFERRED(D-3)
func Confirm(opts Options) error {
	if opts.Disabled {
		return ErrDisabled
	}
	if !opts.IsTTY {
		return ErrNonInteractive
	}
	if opts.In == nil || opts.PromptOut == nil {
		return ErrNonInteractive
	}

	rng := opts.Rand
	if rng == nil {
		rng = rand.Reader
	}

	reader := bufio.NewReader(opts.In)

	// Confirmation 1/2: explicit warning and y/N confirmation.
	if _, err := fmt.Fprintf(
		opts.PromptOut,
		"WARNING: you are about to print plaintext secret %q (source %q).\nConfirmation 1/2 — Continue? [y/N]: ",
		opts.Key,
		opts.Source,
	); err != nil {
		return err
	}

	ans1, err := readLine(reader)
	if err != nil {
		return ErrAborted
	}
	ans1 = strings.ToLower(strings.TrimSpace(ans1))
	if ans1 != "y" && ans1 != "yes" {
		return ErrAborted
	}

	// Confirmation 2/2: random challenge code + exact secret key name.
	code, err := challengeCode(rng)
	if err != nil {
		return fmt.Errorf("generate confirmation challenge: %w", err)
	}
	expected := fmt.Sprintf("%s %s", opts.Key, code)
	if _, err := fmt.Fprintf(
		opts.PromptOut,
		"Confirmation 2/2 — Type %q to reveal: ",
		expected,
	); err != nil {
		return err
	}

	ans2, err := readLine(reader)
	if err != nil {
		return ErrAborted
	}
	if strings.TrimSpace(ans2) != expected {
		return ErrAborted
	}

	// Confirmation 3: native OS dialog, outside the terminal a process may drive.
	if opts.Presence == nil {
		return ErrPresenceUnavailable
	}
	if _, err := fmt.Fprintln(opts.PromptOut, "Approve the reveal in the OS confirmation dialog..."); err != nil {
		return err
	}
	return opts.Presence(opts.Key, opts.Source)
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if errors.Is(err, io.EOF) && line == "" {
		return "", io.EOF
	}
	return line, nil
}

func challengeCode(rng io.Reader) (string, error) {
	var b [2]byte
	if _, err := io.ReadFull(rng, b[:]); err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(b[:])), nil
}
