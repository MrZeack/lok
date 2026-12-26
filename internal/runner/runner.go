package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/MrZeack/lok/internal/secret"
)

// Options configures child command execution with injected secrets.
type Options struct {
	Command        []string
	Secrets        []secret.Secret
	BaseEnv        []string
	Dir            string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	ForwardSignals bool
}

// MergeEnv overlays secrets onto base environment entries by EnvName.
func MergeEnv(base []string, secrets []secret.Secret) []string {
	overrides := make(map[string]string, len(secrets))
	for _, sec := range secrets {
		if sec.EnvName != "" {
			overrides[sec.EnvName] = sec.Value
		}
	}

	result := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]struct{}, len(overrides))

	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if val, replaced := overrides[k]; replaced {
				result = append(result, k+"="+val)
				seen[k] = struct{}{}
				continue
			}
		}
		result = append(result, entry)
	}

	extraKeys := make([]string, 0, len(overrides))
	for k := range overrides {
		if _, ok := seen[k]; !ok {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)
	for _, k := range extraKeys {
		result = append(result, k+"="+overrides[k])
	}

	return result
}

// Run executes the target command with secrets injected into its environment,
// redacting stdout/stderr by default and returning the child's exit code.
func Run(ctx context.Context, opts Options) (int, error) {
	if len(opts.Command) == 0 {
		return 1, errors.New("no command provided to execute")
	}

	if err := checkEnvNames(opts.Secrets); err != nil {
		return 1, err
	}

	baseEnv := opts.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ()
	}

	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	var outRedactor, errRedactor *Redactor
	cmdStdout := stdout
	cmdStderr := stderr
	if len(opts.Secrets) > 0 {
		outRedactor = NewRedactor(stdout, opts.Secrets)
		errRedactor = NewRedactor(stderr, opts.Secrets)
		cmdStdout = outRedactor
		cmdStderr = errRedactor
	}

	cmd := exec.CommandContext(ctx, opts.Command[0], opts.Command[1:]...) //nolint:gosec // running the user's command is the purpose of lok run
	cmd.Env = MergeEnv(baseEnv, opts.Secrets)
	cmd.Dir = opts.Dir
	cmd.Stdin = opts.Stdin
	cmd.Stdout = cmdStdout
	cmd.Stderr = cmdStderr

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start %q: %w", opts.Command[0], err)
	}

	var stopSignals func()
	if opts.ForwardSignals {
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			for {
				select {
				case sig := <-sigCh:
					if cmd.Process != nil {
						_ = cmd.Process.Signal(sig)
					}
				case <-done:
					return
				}
			}
		}()
		stopSignals = func() {
			signal.Stop(sigCh)
			close(done)
		}
	}

	waitErr := cmd.Wait()
	if stopSignals != nil {
		stopSignals()
	}

	var flushErr error
	if outRedactor != nil {
		flushErr = errors.Join(flushErr, outRedactor.Flush())
	}
	if errRedactor != nil {
		flushErr = errors.Join(flushErr, errRedactor.Flush())
	}
	if flushErr != nil {
		return 1, flushErr
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, waitErr
	}
	return 0, nil
}

func checkEnvNames(secrets []secret.Secret) error {
	var refused []string
	for _, sec := range secrets {
		if secret.IsDangerousEnvName(sec.EnvName) {
			refused = append(refused, fmt.Sprintf("%s (%s)", sec.EnvName, sec.Source))
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("refusing to inject variables that control process execution: %s; rename these keys", strings.Join(refused, ", "))
	}
	return nil
}
