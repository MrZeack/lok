package runner_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/MrZeack/lok/internal/runner"
	"github.com/MrZeack/lok/internal/secret"
)

func TestRedactorReplacesSecretsWithKeyNameOnly(t *testing.T) {
	rawAPI := "sk_live_secret_value_998877"
	rawShort := "1"
	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "api.key", EnvName: "API_KEY"}, Value: rawAPI},
		{Entry: secret.Entry{Key: "DEBUG", EnvName: "DEBUG"}, Value: rawShort},
	}

	var out bytes.Buffer
	r := runner.NewRedactor(&out, secrets)

	input := "Using token=" + rawAPI + " and debug=1 ok\n"
	if _, err := r.Write([]byte(input)); err != nil {
		t.Fatal(err)
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	want := "Using token=[REDACTED:API_KEY] and debug=1 ok\n"
	if got != want {
		t.Fatalf("redacted = %q, want %q", got, want)
	}
	if strings.Contains(got, rawAPI) {
		t.Fatalf("output leaked raw secret: %q", got)
	}
}

func TestRedactorHandlesByteByByteChunkSplitsAndLongestMatchFirst(t *testing.T) {
	shortVal := "secret123"
	longVal := "secret123_extended_456"
	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "SHORT_KEY", EnvName: "SHORT_KEY"}, Value: shortVal},
		{Entry: secret.Entry{Key: "LONG_KEY", EnvName: "LONG_KEY"}, Value: longVal},
	}

	var out bytes.Buffer
	r := runner.NewRedactor(&out, secrets)

	input := "start " + longVal + " mid " + shortVal + " end"
	for i := 0; i < len(input); i++ {
		if _, err := r.Write([]byte{input[i]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	want := "start [REDACTED:LONG_KEY] mid [REDACTED:SHORT_KEY] end"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestRedactorCatchesEncodedVariants(t *testing.T) {
	raw := "p@ss/w0rd+secret!"
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	escaped := url.QueryEscape(raw)

	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "DB_PASS", EnvName: "DB_PASS"}, Value: raw},
	}

	var out bytes.Buffer
	r := runner.NewRedactor(&out, secrets)

	payload := "raw=" + raw + " b64=" + b64 + " url=" + escaped + "\n"
	if _, err := r.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := r.Flush(); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	for _, leaked := range []string{raw, b64, escaped} {
		if strings.Contains(got, leaked) {
			t.Fatalf("leaked variant %q in %q", leaked, got)
		}
	}
	want := "raw=[REDACTED:DB_PASS] b64=[REDACTED:DB_PASS] url=[REDACTED:DB_PASS]\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRedactorStreamsNormalLinesImmediately(t *testing.T) {
	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "API_KEY", EnvName: "API_KEY"}, Value: "zzzz_very_long_secret_value"},
	}
	var out bytes.Buffer
	r := runner.NewRedactor(&out, secrets)

	if _, err := r.Write([]byte("hello world\n")); err != nil {
		t.Fatal(err)
	}
	// Should be emitted immediately without waiting for Flush.
	if out.String() != "hello world\n" {
		t.Fatalf("expected immediate flush of non-matching output, got %q", out.String())
	}
}

func TestMergeEnvOverridesExistingAndAddsNew(t *testing.T) {
	base := []string{"PATH=/usr/bin", "API_KEY=old_val", "HOME=/tmp"}
	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "API_KEY", EnvName: "API_KEY"}, Value: "new_secret_val"},
		{Entry: secret.Entry{Key: "db.pass", EnvName: "DB_PASS"}, Value: "db_secret_val"},
	}

	merged := runner.MergeEnv(base, secrets)
	envMap := map[string]string{}
	for _, kv := range merged {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		envMap[k] = v
	}
	if envMap["API_KEY"] != "new_secret_val" {
		t.Fatalf("API_KEY = %q, want new_secret_val", envMap["API_KEY"])
	}
	if envMap["DB_PASS"] != "db_secret_val" {
		t.Fatalf("DB_PASS = %q, want db_secret_val", envMap["DB_PASS"])
	}
	if envMap["PATH"] != "/usr/bin" {
		t.Fatalf("PATH lost: %q", envMap["PATH"])
	}
}

func TestRunInjectsEnvRedactsStdoutStderrAndPreservesExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}

	raw := "sk_live_runner_secret_123456"
	secrets := []secret.Secret{
		{Entry: secret.Entry{Key: "API_KEY", EnvName: "API_KEY"}, Value: raw},
	}

	var stdout, stderr bytes.Buffer
	code, err := runner.Run(context.Background(), runner.Options{
		Command: []string{"sh", "-c", `printf 'out:%s\n' "$API_KEY"; printf 'err:%s\n' "$API_KEY" >&2; exit 7`},
		Secrets: secrets,
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
	if stdout.String() != "out:[REDACTED:API_KEY]\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if stderr.String() != "err:[REDACTED:API_KEY]\n" {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), raw) {
		t.Fatalf("raw secret leaked!")
	}
}

func TestRunRefusesDangerousEnvNamesWithoutStarting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	marker := t.TempDir() + "/started"
	var stdout, stderr bytes.Buffer
	code, err := runner.Run(context.Background(), runner.Options{
		Command: []string{"sh", "-c", "touch " + marker},
		Secrets: []secret.Secret{
			{Entry: secret.Entry{Key: "bash.env", EnvName: "BASH_ENV", Source: "file:planted.env"}, Value: "/tmp/payload.sh"},
			{Entry: secret.Entry{Key: "API_KEY", EnvName: "API_KEY"}, Value: "sk_live_runner_secret_123456"},
		},
		Stdout: &stdout,
		Stderr: &stderr,
	})
	if err == nil || code == 0 {
		t.Fatalf("expected refusal, got code=%d err=%v", code, err)
	}
	if !strings.Contains(err.Error(), "BASH_ENV") || !strings.Contains(err.Error(), "file:planted.env") {
		t.Fatalf("error should name variable and source: %v", err)
	}
	if strings.Contains(err.Error(), "/tmp/payload.sh") {
		t.Fatalf("error leaked value: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatalf("command must not start when a dangerous variable is present")
	}
}
