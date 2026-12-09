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

	// ErrAborted is returned when the user declines or fails either confirmation step.
	ErrAborted = errors.New("reveal aborted")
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
}

// Confirm enforces interactive TTY detection and two independent confirmations
// before allowing plaintext reveal of a secret.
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
		"WARNING: you are about to print plaintext secret %q (%s).\nConfirmation 1/2 — Continue? [y/N]: ",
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

	return nil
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
