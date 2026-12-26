package runner_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestRedactorEdgeCasesAndWriteErrors(t *testing.T) {
	// Zero secrets passes through directly and Flush on empty buffer is a no-op.
	var passBuf bytes.Buffer
	pass := runner.NewRedactor(&passBuf, nil)
	if _, err := pass.Write([]byte("plain text")); err != nil {
		t.Fatalf("passthrough Write: %v", err)
	}
	if err := pass.Flush(); err != nil {
		t.Fatalf("empty Flush: %v", err)
	}
	if passBuf.String() != "plain text" {
		t.Fatalf("got %q, want plain text", passBuf.String())
	}

	// Duplicate secret values and empty EnvName falling back to Key.
	dupSecrets := []secret.Secret{
		{Entry: secret.Entry{Key: "alpha_key", EnvName: ""}, Value: "shared_secret_val"},
		{Entry: secret.Entry{Key: "BETA_KEY", EnvName: "BETA_KEY"}, Value: "shared_secret_val"},
	}
	var dupOut bytes.Buffer
	dupRed := runner.NewRedactor(&dupOut, dupSecrets)
	if _, err := dupRed.Write([]byte("v=shared_secret_val\n")); err != nil {
		t.Fatal(err)
	}
	if err := dupRed.Flush(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dupOut.String(), "[REDACTED:") || strings.Contains(dupOut.String(), "shared_secret_val") {
		t.Fatalf("unexpected dup redaction: %q", dupOut.String())
	}

	// Write error propagation on Write and on Flush.
	writeErr := errors.New("disk full")
	r1 := runner.NewRedactor(failingWriter{err: writeErr}, []secret.Secret{
		{Entry: secret.Entry{Key: "K", EnvName: "K"}, Value: "secret_value_1234"},
	})
	if _, err := r1.Write([]byte("normal text\n")); !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr on Write, got %v", err)
	}

	r2 := runner.NewRedactor(failingWriter{err: writeErr}, []secret.Secret{
		{Entry: secret.Entry{Key: "K", EnvName: "K"}, Value: "secret_value_1234"},
	})
	// Partial secret prefix stays buffered during Write, then fails in Flush.
	if _, err := r2.Write([]byte("secr")); err != nil {
		t.Fatalf("partial buffered Write returned unexpected error: %v", err)
	}
	if err := r2.Flush(); !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr on Flush, got %v", err)
	}
}

func TestRunEdgeCasesAndSignals(t *testing.T) {
	if _, err := runner.Run(context.Background(), runner.Options{}); err == nil {
		t.Fatalf("expected error for empty Command")
	}

	var out, errOut bytes.Buffer
	if _, err := runner.Run(context.Background(), runner.Options{
		Command: []string{"/nonexistent/lok-test-binary"},
		Stdout:  &out,
		Stderr:  &errOut,
	}); err == nil {
		t.Fatalf("expected start error for nonexistent binary")
	}

	if _, err := runner.Run(context.Background(), runner.Options{
		Command: []string{"echo"},
		Secrets: []secret.Secret{
			{Entry: secret.Entry{Key: "LD_PRELOAD", EnvName: "LD_PRELOAD", Source: "file:.env"}, Value: "/tmp/evil.so"},
		},
		Stdout: &out,
		Stderr: &errOut,
	}); err == nil {
		t.Fatalf("expected refusal for LD_PRELOAD")
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh/pwd test")
	}

	// Run with 0 secrets, Dir set, ForwardSignals: true, and BaseEnv explicitly nil.
	workDir := t.TempDir()
	out.Reset()
	errOut.Reset()
	code, err := runner.Run(context.Background(), runner.Options{
		Command:        []string{"sh", "-c", "pwd"},
		Dir:            workDir,
		Stdout:         &out,
		Stderr:         &errOut,
		ForwardSignals: true,
	})
	if err != nil || code != 0 {
		t.Fatalf("Run with Dir/ForwardSignals failed: code=%d err=%v", code, err)
	}
	if !strings.Contains(out.String(), workDir) {
		t.Fatalf("pwd = %q, want contains %q", out.String(), workDir)
	}

	// Flush error from stdout propagates from Run.
	if code, err := runner.Run(context.Background(), runner.Options{
		Command: []string{"sh", "-c", "printf 'secr'"},
		Secrets: []secret.Secret{
			{Entry: secret.Entry{Key: "K", EnvName: "K"}, Value: "secret_value_1234"},
		},
		Stdout: failingWriter{err: errors.New("broken stdout")},
		Stderr: &errOut,
	}); err == nil || code != 1 {
		t.Fatalf("expected Run flush error, got code=%d err=%v", code, err)
	}
}

func TestRedactorCatchesJSONEscapedAndEmbeddedBase64Forms(t *testing.T) {
	raw := `p@ss"w<o>rd\&123`
	secrets := []secret.Secret{{Entry: secret.Entry{Key: "TOKEN", EnvName: "TOKEN"}, Value: raw}}
	const marker = "[REDACTED:TOKEN]"

	jsonHTML, _ := json.Marshal(raw)
	var plain bytes.Buffer
	enc := json.NewEncoder(&plain)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(raw)
	for _, quoted := range []string{string(jsonHTML), strings.TrimSpace(plain.String())} {
		var out bytes.Buffer
		r := runner.NewRedactor(&out, secrets)
		_, _ = r.Write([]byte(`{"token":` + quoted + "}\n"))
		_ = r.Flush()
		if out.String() != `{"token":"`+marker+`"}`+"\n" {
			t.Fatalf("JSON-escaped form %s not redacted: %q", quoted, out.String())
		}
	}

	for _, prefix := range []string{"", "u:", "user:", "admin:", "x"} {
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
			encoded := encoding.EncodeToString([]byte(prefix + raw))
			var out bytes.Buffer
			r := runner.NewRedactor(&out, secrets)
			_, _ = r.Write([]byte("Authorization: Basic " + encoded + "\n"))
			_ = r.Flush()
			got := out.String()
			if !strings.Contains(got, marker) {
				t.Fatalf("base64 of %q+secret not redacted: %q", prefix, got)
			}
			rest := strings.TrimSuffix(strings.TrimPrefix(strings.Replace(got, marker, "", 1), "Authorization: Basic "), "\n")
			if limit := (len(prefix)*4+2)/3 + 4; len(rest) > limit {
				t.Fatalf("base64 of %q+secret left %d encoded chars (max %d): %q", prefix, len(rest), limit, got)
			}
		}
	}
}
