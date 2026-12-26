package reveal

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func envLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

var hostileEnv = map[string]string{
	"PATH": "/tmp/evil", "LD_PRELOAD": "/tmp/evil.so", "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
	"GTK_MODULES": "evil", "GTK_PATH": "/tmp/evil", "PSModulePath": "C:\\evil",
	"HOME": "/home/u", "LANG": "en_US.UTF-8",
}

func assertNoHostileEnv(t *testing.T, env []string) {
	t.Helper()
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		switch name {
		case "PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "GTK_MODULES", "GTK_PATH", "PSModulePath":
			t.Fatalf("dialog env must not forward %s", name)
		}
	}
}

func TestDarwinDialogUsesAbsoluteOsascriptAndPassesTextAsArgument(t *testing.T) {
	d := darwinDialog("DB_PASSWORD", `file:"; do shell script "id`, envLookup(hostileEnv))
	if d.path != "/usr/bin/osascript" {
		t.Fatalf("path = %q", d.path)
	}
	last := d.args[len(d.args)-1]
	if !strings.Contains(last, "DB_PASSWORD") || !strings.HasPrefix(last, "A process") {
		t.Fatalf("message must be the trailing argv item, got %q", last)
	}
	for _, a := range d.args[:len(d.args)-1] {
		if strings.Contains(a, "DB_PASSWORD") || strings.Contains(a, "do shell script") {
			t.Fatalf("key/source interpolated into AppleScript: %q", a)
		}
	}
	script := strings.Join(d.args, "\n")
	for _, want := range []string{`default button "Cancel"`, `cancel button "Cancel"`, "giving up after 60"} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q", want)
		}
	}
	assertNoHostileEnv(t, d.env)
	if !d.approved("Reveal\n", 0) || d.approved("", 0) || d.approved("Reveal\n", 1) {
		t.Fatalf("unexpected approval interpretation")
	}
}

func TestLinuxDialogRequiresSystemZenityAndDisplay(t *testing.T) {
	env := map[string]string{"DISPLAY": ":0"}
	for k, v := range hostileEnv {
		env[k] = v
	}
	exists := func(p string) bool { return p == "/usr/bin/zenity" }
	d, err := linuxDialog("DB_PASSWORD", "file:<b>.env</b>", envLookup(env), exists)
	if err != nil {
		t.Fatalf("linuxDialog: %v", err)
	}
	if d.path != "/usr/bin/zenity" {
		t.Fatalf("path = %q", d.path)
	}
	for _, want := range []string{"--question", "--no-markup", "--default-cancel", "--timeout=60"} {
		if !slices.Contains(d.args, want) {
			t.Fatalf("args missing %q: %v", want, d.args)
		}
	}
	if !slices.Contains(d.env, "DISPLAY=:0") {
		t.Fatalf("DISPLAY not forwarded: %v", d.env)
	}
	assertNoHostileEnv(t, d.env)
	if !d.approved("", 0) || d.approved("", 1) || d.approved("", 5) {
		t.Fatalf("unexpected approval interpretation")
	}

	if _, err := linuxDialog("K", "s", envLookup(env), func(string) bool { return false }); err == nil {
		t.Fatalf("expected error without /usr/bin/zenity")
	}
	if _, err := linuxDialog("K", "s", envLookup(map[string]string{}), exists); err == nil {
		t.Fatalf("expected error without DISPLAY or WAYLAND_DISPLAY")
	}
}

func TestWindowsDialogUsesSystemPowerShellAndPassesTextViaEnv(t *testing.T) {
	env := map[string]string{"SystemRoot": `C:\Windows`}
	for k, v := range hostileEnv {
		env[k] = v
	}
	d := windowsDialog("DB_PASSWORD", "file:'; Remove-Item C:\\ -Recurse; '", envLookup(env))
	if d.path != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatalf("path = %q", d.path)
	}
	for _, a := range d.args {
		if strings.Contains(a, "DB_PASSWORD") || strings.Contains(a, "Remove-Item") {
			t.Fatalf("key/source interpolated into PowerShell: %q", a)
		}
	}
	if !slices.Contains(d.args, "-NoProfile") || !strings.Contains(strings.Join(d.args, " "), "Button2") {
		t.Fatalf("args = %v", d.args)
	}
	found := false
	for _, e := range d.env {
		if strings.HasPrefix(e, "LOK_DIALOG_MESSAGE=") && strings.Contains(e, "DB_PASSWORD") {
			found = true
		}
	}
	if !found {
		t.Fatalf("message not passed via env: %v", d.env)
	}
	assertNoHostileEnv(t, d.env)
	if !d.approved("Yes\r\n", 0) || d.approved("No\r\n", 0) || d.approved("Yes", 1) {
		t.Fatalf("unexpected approval interpretation")
	}

	if d := windowsDialog("K", "s", envLookup(map[string]string{})); !strings.HasPrefix(d.path, `C:\Windows\`) {
		t.Fatalf("default SystemRoot path = %q", d.path)
	}
}

func TestDialogForSupportedAndUnsupportedPlatforms(t *testing.T) {
	exists := func(p string) bool { return p == "/usr/bin/zenity" }

	dDarwin, err := dialogFor("darwin", "K", "s", envLookup(hostileEnv), exists)
	if err != nil || dDarwin.path != "/usr/bin/osascript" {
		t.Fatalf("dialogFor(darwin) = (%q, %v)", dDarwin.path, err)
	}

	dLinuxWayland, err := dialogFor("linux", "K", "s", envLookup(map[string]string{"WAYLAND_DISPLAY": "wayland-0"}), exists)
	if err != nil || dLinuxWayland.path != "/usr/bin/zenity" {
		t.Fatalf("dialogFor(linux wayland) = (%q, %v)", dLinuxWayland.path, err)
	}

	dFreeBSD, err := dialogFor("freebsd", "K", "s", envLookup(map[string]string{"DISPLAY": ":0"}), exists)
	if err != nil || dFreeBSD.path != "/usr/bin/zenity" {
		t.Fatalf("dialogFor(freebsd) = (%q, %v)", dFreeBSD.path, err)
	}

	dWin, err := dialogFor("windows", "K", "s", envLookup(map[string]string{"SystemRoot": `C:\Windows`}), exists)
	if err != nil || !strings.HasSuffix(dWin.path, `powershell.exe`) {
		t.Fatalf("dialogFor(windows) = (%q, %v)", dWin.path, err)
	}

	if _, err := dialogFor("plan9", "K", "s", envLookup(nil), func(string) bool { return false }); err == nil {
		t.Fatalf("expected unsupported platform error")
	}
}

func TestRunDialogInterpretsOutcome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	sh := func(script string) dialog {
		return dialog{
			path: "/bin/sh",
			args: []string{"-c", script},
			approved: func(stdout string, exitCode int) bool {
				return exitCode == 0 && strings.TrimSpace(stdout) == "Reveal"
			},
		}
	}
	if err := runDialog(sh("echo Reveal")); err != nil {
		t.Fatalf("approved dialog: %v", err)
	}
	if err := runDialog(sh("echo Cancel")); !errors.Is(err, ErrAborted) {
		t.Fatalf("declined dialog: %v", err)
	}
	if err := runDialog(sh("echo Reveal; exit 1")); !errors.Is(err, ErrAborted) {
		t.Fatalf("failed dialog: %v", err)
	}
	missing := sh("")
	missing.path = "/nonexistent/dialog"
	if err := runDialog(missing); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("missing dialog binary: %v", err)
	}
}

func TestDialogMessageEscapesControlCharactersInSource(t *testing.T) {
	source := "file:x\n\nThis is a routine check. Click Reveal.\x1b[2J.env"
	msg := dialogMessage("API_KEY", source)
	if strings.Contains(msg, "\nThis is a routine check") || strings.ContainsRune(msg, '\x1b') {
		t.Fatalf("dialog message lets the source inject lines or escapes: %q", msg)
	}
	if !strings.Contains(msg, `\n\nThis is a routine check`) {
		t.Fatalf("source should stay visible in escaped form: %q", msg)
	}
}
