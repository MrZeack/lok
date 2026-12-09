package reveal_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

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
