package reveal_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/MrZeack/lok/internal/reveal"
)

func TestConfirmRejectsNonInteractiveTTY(t *testing.T) {
	var promptOut bytes.Buffer
	err := reveal.Confirm(reveal.Options{
		Key:       "OPENAI_API_KEY",
		Source:    "keyring:default",
		In:        strings.NewReader("y\nOPENAI_API_KEY 0102\n"),
		PromptOut: &promptOut,
		IsTTY:     false,
		Rand:      bytes.NewReader([]byte{0x01, 0x02}),
	})
	if !errors.Is(err, reveal.ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive, got %v", err)
	}
}

func TestConfirmRejectsWhenDisabledByPolicy(t *testing.T) {
	var promptOut bytes.Buffer
	err := reveal.Confirm(reveal.Options{
		Key:       "OPENAI_API_KEY",
		Source:    "keyring:default",
		In:        strings.NewReader("y\nOPENAI_API_KEY 0102\n"),
		PromptOut: &promptOut,
		IsTTY:     true,
		Disabled:  true,
		Rand:      bytes.NewReader([]byte{0x01, 0x02}),
	})
	if !errors.Is(err, reveal.ErrDisabled) {
		t.Fatalf("expected ErrDisabled, got %v", err)
	}
}

func TestConfirmRequiresBothConfirmations(t *testing.T) {
	t.Run("aborts on first prompt decline", func(t *testing.T) {
		var promptOut bytes.Buffer
		err := reveal.Confirm(reveal.Options{
			Key:       "DB_PASSWORD",
			Source:    "file:.env",
			In:        strings.NewReader("n\n"),
			PromptOut: &promptOut,
			IsTTY:     true,
			Rand:      bytes.NewReader([]byte{0xab, 0xcd}),
		})
		if !errors.Is(err, reveal.ErrAborted) {
			t.Fatalf("expected ErrAborted, got %v", err)
		}
		if strings.Contains(promptOut.String(), "Confirmation 2/2") {
			t.Fatalf("should not reach second confirmation after declining first")
		}
	})

	t.Run("aborts on wrong second challenge", func(t *testing.T) {
		var promptOut bytes.Buffer
		err := reveal.Confirm(reveal.Options{
			Key:       "DB_PASSWORD",
			Source:    "file:.env",
			In:        strings.NewReader("yes\nDB_PASSWORD WRONG\n"),
			PromptOut: &promptOut,
			IsTTY:     true,
			Rand:      bytes.NewReader([]byte{0xab, 0xcd}),
		})
		if !errors.Is(err, reveal.ErrAborted) {
			t.Fatalf("expected ErrAborted, got %v", err)
		}
	})

	t.Run("succeeds when both confirmations match exactly", func(t *testing.T) {
		var promptOut bytes.Buffer
		err := reveal.Confirm(reveal.Options{
			Key:       "DB_PASSWORD",
			Source:    "file:.env",
			In:        strings.NewReader("y\nDB_PASSWORD ABCD\n"),
			PromptOut: &promptOut,
			IsTTY:     true,
			Rand:      bytes.NewReader([]byte{0xab, 0xcd}),
			Presence:  func(string, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if !strings.Contains(promptOut.String(), "DB_PASSWORD ABCD") {
			t.Fatalf("prompt output did not display challenge code:\n%s", promptOut.String())
		}
	})
}

func TestConfirmHandlesEOFAndMissingStreams(t *testing.T) {
	if err := reveal.Confirm(reveal.Options{Key: "K", IsTTY: true}); !errors.Is(err, reveal.ErrNonInteractive) {
		t.Fatalf("expected ErrNonInteractive with nil streams, got %v", err)
	}
	var out bytes.Buffer
	if err := reveal.Confirm(reveal.Options{
		Key:       "K",
		Source:    "keyring:default",
		In:        strings.NewReader(""),
		PromptOut: &out,
		IsTTY:     true,
	}); !errors.Is(err, reveal.ErrAborted) {
		t.Fatalf("expected ErrAborted on immediate EOF, got %v", err)
	}
	if err := reveal.Confirm(reveal.Options{
		Key:       "K",
		Source:    "keyring:default",
		In:        strings.NewReader("y\n"),
		PromptOut: &out,
		IsTTY:     true,
		Rand:      bytes.NewReader([]byte{0x12, 0x34}),
	}); !errors.Is(err, reveal.ErrAborted) {
		t.Fatalf("expected ErrAborted on second-prompt EOF, got %v", err)
	}
}

func TestConfirmRequiresOSPresenceApprovalLast(t *testing.T) {
	base := func() reveal.Options {
		return reveal.Options{
			Key:       "DB_PASSWORD",
			Source:    "file:.env",
			In:        strings.NewReader("y\nDB_PASSWORD ABCD\n"),
			PromptOut: &bytes.Buffer{},
			IsTTY:     true,
			Rand:      bytes.NewReader([]byte{0xab, 0xcd}),
		}
	}

	t.Run("fails closed without a presence check", func(t *testing.T) {
		opts := base()
		opts.Presence = nil
		if err := reveal.Confirm(opts); !errors.Is(err, reveal.ErrPresenceUnavailable) {
			t.Fatalf("expected ErrPresenceUnavailable, got %v", err)
		}
	})

	t.Run("aborts when the dialog is not approved", func(t *testing.T) {
		opts := base()
		opts.Presence = func(string, string) error { return reveal.ErrAborted }
		if err := reveal.Confirm(opts); !errors.Is(err, reveal.ErrAborted) {
			t.Fatalf("expected ErrAborted, got %v", err)
		}
	})

	t.Run("is not shown when terminal confirmation fails", func(t *testing.T) {
		opts := base()
		opts.In = strings.NewReader("n\n")
		called := false
		opts.Presence = func(string, string) error { called = true; return nil }
		_ = reveal.Confirm(opts)
		if called {
			t.Fatalf("presence dialog must only appear after both terminal confirmations")
		}
	})

	t.Run("receives key and source and allows reveal on approval", func(t *testing.T) {
		opts := base()
		var gotKey, gotSource string
		opts.Presence = func(k, s string) error { gotKey, gotSource = k, s; return nil }
		if err := reveal.Confirm(opts); err != nil {
			t.Fatalf("expected approval, got %v", err)
		}
		if gotKey != "DB_PASSWORD" || gotSource != "file:.env" {
			t.Fatalf("presence got (%q, %q)", gotKey, gotSource)
		}
	})
}

type failAfterNWriter struct {
	failOn int
	calls  int
	err    error
}

func (w *failAfterNWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls >= w.failOn {
		return 0, w.err
	}
	return len(p), nil
}

func TestConfirmHandlesRandAndWriterErrors(t *testing.T) {
	writeErr := errors.New("stderr closed")
	if err := reveal.Confirm(reveal.Options{
		Key:       "K",
		Source:    "file:.env",
		In:        strings.NewReader("y\n"),
		PromptOut: &failAfterNWriter{failOn: 1, err: writeErr},
		IsTTY:     true,
		Presence:  func(string, string) error { return nil },
	}); !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr on first prompt, got %v", err)
	}

	if err := reveal.Confirm(reveal.Options{
		Key:       "K",
		Source:    "file:.env",
		In:        strings.NewReader("y\nK 0000\n"),
		PromptOut: &failAfterNWriter{failOn: 2, err: writeErr},
		IsTTY:     true,
		Rand:      bytes.NewReader([]byte{0x01, 0x02}),
		Presence:  func(string, string) error { return nil },
	}); !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr on second prompt, got %v", err)
	}

	if err := reveal.Confirm(reveal.Options{
		Key:       "K",
		Source:    "file:.env",
		In:        strings.NewReader("y\n"),
		PromptOut: &bytes.Buffer{},
		IsTTY:     true,
		Rand:      iotest.ErrReader(errors.New("entropy unavailable")),
		Presence:  func(string, string) error { return nil },
	}); err == nil || !strings.Contains(err.Error(), "entropy unavailable") {
		t.Fatalf("expected rand error, got %v", err)
	}
}

func TestConfirmPromptEscapesControlCharactersInSource(t *testing.T) {
	var out bytes.Buffer
	_ = reveal.Confirm(reveal.Options{
		Key:       "API_KEY",
		Source:    "file:x\x1b]0;pwned\x07\nfake prompt.env",
		In:        strings.NewReader("n\n"),
		PromptOut: &out,
		IsTTY:     true,
	})
	if strings.ContainsAny(out.String(), "\x1b\x07") || strings.Contains(out.String(), "\nfake prompt") {
		t.Fatalf("prompt lets the source inject terminal escapes or lines: %q", out.String())
	}
}
