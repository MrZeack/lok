package reveal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const dialogTimeout = 90 * time.Second

// dialog is a native OS confirmation prompt run from an absolute system path with a
// minimal environment, so PATH, loader or toolkit variables cannot replace or hook it.
type dialog struct {
	path     string
	args     []string
	env      []string
	approved func(stdout string, exitCode int) bool
}

// OSPresence asks for approval in a native OS dialog (macOS, Linux with zenity, Windows).
// It returns ErrAborted unless the user explicitly clicks the approve button.
func OSPresence(key, source string) error {
	exists := func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && info.Mode().IsRegular()
	}
	d, err := dialogFor(runtime.GOOS, key, source, os.LookupEnv, exists)
	if err != nil {
		return err
	}

	return runDialog(d)
}

func runDialog(d dialog) error {
	ctx, cancel := context.WithTimeout(context.Background(), dialogTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.path, d.args...) //nolint:gosec // fixed system dialog binary; the message is passed as data
	cmd.Env = d.env
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return fmt.Errorf("%w: %w", ErrPresenceUnavailable, err)
		}
		exitCode = exitErr.ExitCode()
	}
	if !d.approved(stdout.String(), exitCode) {
		return fmt.Errorf("%w: not approved in the OS confirmation dialog", ErrAborted)
	}
	return nil
}

func dialogFor(goos, key, source string, lookup func(string) (string, bool), exists func(string) bool) (dialog, error) {
	switch goos {
	case "darwin":
		return darwinDialog(key, source, lookup), nil
	case "linux", "freebsd", "openbsd", "netbsd":
		return linuxDialog(key, source, lookup, exists)
	case "windows":
		return windowsDialog(key, source, lookup), nil
	default:
		return dialog{}, fmt.Errorf("%w: no native dialog on %s", ErrPresenceUnavailable, goos)
	}
}

func dialogMessage(key, source string) string {
	return fmt.Sprintf("A process is requesting to reveal secret %q (source %q) in plaintext.\n\n"+
		"Approve only if you just ran 'lok get --reveal' yourself.", key, source)
}

func allowEnv(lookup func(string) (string, bool), names ...string) []string {
	var env []string
	for _, n := range names {
		if v, ok := lookup(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

func darwinDialog(key, source string, lookup func(string) (string, bool)) dialog {
	return dialog{
		path: "/usr/bin/osascript",
		args: []string{
			"-e", "on run argv",
			"-e", `display dialog (item 1 of argv) with title "lok" buttons {"Cancel", "Reveal"} default button "Cancel" cancel button "Cancel" with icon caution giving up after 60`,
			"-e", "return button returned of result",
			"-e", "end run",
			dialogMessage(key, source),
		},
		env: allowEnv(lookup, "HOME", "USER", "LANG", "LC_ALL", "TMPDIR"),
		approved: func(stdout string, exitCode int) bool {
			return exitCode == 0 && strings.TrimSpace(stdout) == "Reveal"
		},
	}
}

func linuxDialog(key, source string, lookup func(string) (string, bool), exists func(string) bool) (dialog, error) {
	const zenity = "/usr/bin/zenity"
	if !exists(zenity) {
		return dialog{}, fmt.Errorf("%w: %s is required for the confirmation dialog", ErrPresenceUnavailable, zenity)
	}
	_, x11 := lookup("DISPLAY")
	_, wayland := lookup("WAYLAND_DISPLAY")
	if !x11 && !wayland {
		return dialog{}, fmt.Errorf("%w: no graphical session (DISPLAY/WAYLAND_DISPLAY unset)", ErrPresenceUnavailable)
	}
	return dialog{
		path: zenity,
		args: []string{
			"--question", "--no-markup", "--default-cancel", "--timeout=60",
			"--title=lok", "--ok-label=Reveal", "--cancel-label=Cancel",
			"--text=" + dialogMessage(key, source),
		},
		env: allowEnv(lookup, "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
			"DBUS_SESSION_BUS_ADDRESS", "HOME", "LANG", "LC_ALL"),
		approved: func(_ string, exitCode int) bool { return exitCode == 0 },
	}, nil
}

func windowsDialog(key, source string, lookup func(string) (string, bool)) dialog {
	root, ok := lookup("SystemRoot")
	if !ok || root == "" {
		root = `C:\Windows`
	}
	script := "Add-Type -AssemblyName System.Windows.Forms; " +
		"$r = [System.Windows.Forms.MessageBox]::Show($env:LOK_DIALOG_MESSAGE, 'lok', 'YesNo', 'Warning', 'Button2'); " +
		"Write-Output $r"
	env := append(allowEnv(lookup, "SystemRoot", "windir", "USERPROFILE", "TEMP", "TMP"),
		"LOK_DIALOG_MESSAGE="+dialogMessage(key, source))
	return dialog{
		path: root + `\System32\WindowsPowerShell\v1.0\powershell.exe`,
		args: []string{"-NoProfile", "-NonInteractive", "-Command", script},
		env:  env,
		approved: func(stdout string, exitCode int) bool {
			return exitCode == 0 && strings.TrimSpace(stdout) == "Yes"
		},
	}
}
