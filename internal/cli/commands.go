package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/MrZeack/lok/internal/config"
	"github.com/MrZeack/lok/internal/reveal"
	"github.com/MrZeack/lok/internal/runner"
	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
)

func (a *App) cmdRun(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, true)

	// Split explicitly at "--" if present so child flags are untouched.
	var flagArgs, cmdArgs []string
	if dashIdx := indexOf(args, "--"); dashIdx >= 0 {
		flagArgs = args[:dashIdx]
		cmdArgs = args[dashIdx+1:]
	} else {
		flagArgs = args
	}

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		return a.errorf("no command specified (usage: lok [flags] -- <command> [args...])")
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")

	stores, err := a.resolveMultiStores(&cf)
	if err != nil {
		return a.errorf("%v", err)
	}
	secrets, err := store.ResolveAll(stores)
	if err != nil {
		return a.errorf("%v", err)
	}

	exitCode, err := runner.Run(ctx, runner.Options{
		Command:        cmdArgs,
		Secrets:        secrets,
		BaseEnv:        a.Environ(),
		Stdin:          a.Stdin,
		Stdout:         a.Stdout,
		Stderr:         a.Stderr,
		ForwardSignals: true,
	})
	if err != nil {
		return a.errorf("%v", err)
	}
	return exitCode
}

func (a *App) cmdSet(args []string) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, false)
	rawMode := fs.Bool("raw", false, "preserve trailing newline when reading from stdin")
	allowEmpty := fs.Bool("allow-empty", false, "allow storing an empty secret value")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) == 0 {
		return a.errorf("usage: lok set [flags] <KEY>")
	}
	if len(pos) > 1 {
		return a.errorf("refusing to accept secret value as a CLI argument (leaks in shell history and process list); pass only <KEY> and provide the value via interactive prompt or stdin")
	}
	key := pos[0]
	if err := secret.ValidateKey(key); err != nil {
		return a.errorf("%v", err)
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")
	target, err := a.resolveSingleStore(&cf)
	if err != nil {
		return a.errorf("%v", err)
	}

	val, err := a.readSecretInput(key, *rawMode)
	if err != nil {
		return a.errorf("%v", err)
	}
	if val == "" && !*allowEmpty {
		return a.errorf("empty secret value rejected (pass --allow-empty to store an empty value)")
	}

	if err := target.Set(key, val); err != nil {
		return a.errorf("%v", err)
	}

	_, _ = fmt.Fprintf(a.Stdout, "Stored %s in %s (%s)\n", key, target.Name(), secret.Mask(val))
	return 0
}

func (a *App) readSecretInput(key string, raw bool) (string, error) {
	if a.IsTTY() && a.ReadPassword != nil {
		_, _ = fmt.Fprintf(a.Stderr, "Enter secret for %s: ", key)
		b, err := a.ReadPassword()
		_, _ = fmt.Fprintln(a.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(b), nil
	}

	data, err := io.ReadAll(a.Stdin)
	if err != nil {
		return "", fmt.Errorf("read secret from stdin: %w", err)
	}
	s := string(data)
	if !raw {
		s = strings.TrimSuffix(s, "\n")
		s = strings.TrimSuffix(s, "\r")
	}
	return s, nil
}

func (a *App) cmdGen(args []string) int {
	fs := flag.NewFlagSet("gen", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, false)
	genType := fs.String("type", string(secret.FormatURLSafe), "generator type: urlsafe, hex, base64, alnum, ascii, uuid")
	length := fs.Int("length", secret.DefaultGenerateLength, "generated secret length (bytes for base64, ignored for uuid)")
	fs.IntVar(length, "l", secret.DefaultGenerateLength, "shorthand for --length")
	force := fs.Bool("force", false, "overwrite if key already exists")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return a.errorf("usage: lok gen [flags] <KEY>")
	}
	key := pos[0]
	if err := secret.ValidateKey(key); err != nil {
		return a.errorf("%v", err)
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")
	target, err := a.resolveSingleStore(&cf)
	if err != nil {
		return a.errorf("%v", err)
	}

	if !*force {
		if _, err := target.Get(key); err == nil {
			return a.errorf("secret %q already exists in %s (use --force to overwrite)", key, target.Name())
		} else if !errors.Is(err, store.ErrNotFound) {
			return a.errorf("%v", err)
		}
	}

	val, err := secret.Generate(secret.GenerateOptions{
		Format: secret.Format(strings.ToLower(strings.TrimSpace(*genType))),
		Length: *length,
		Rand:   a.Rand,
	})
	if err != nil {
		return a.errorf("%v", err)
	}

	if err := target.Set(key, val); err != nil {
		return a.errorf("%v", err)
	}

	_, _ = fmt.Fprintf(a.Stdout, "Generated %s in %s (%s)\n", key, target.Name(), secret.Mask(val))
	return 0
}

func (a *App) cmdGet(args []string) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, false)
	revealFlag := fs.Bool("reveal", false, "reveal plaintext secret (interactive TTY + double confirmation required)")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return a.errorf("usage: lok get [flags] <KEY>")
	}
	key := pos[0]
	if err := secret.ValidateKey(key); err != nil {
		return a.errorf("%v", err)
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")

	sec, err := a.lookupSecret(&cf, key)
	if err != nil {
		return a.errorf("%v", formatStoreErr(key, err))
	}

	if !*revealFlag {
		_, _ = fmt.Fprintln(a.Stdout, secret.Mask(sec.Value))
		return 0
	}

	noRevealVal, _ := a.LookupEnv("LOK_NO_REVEAL")
	if err := reveal.Confirm(reveal.Options{
		Key:       sec.Key,
		Source:    sec.Source,
		In:        a.Stdin,
		PromptOut: a.Stderr,
		IsTTY:     a.IsTTY(),
		Disabled:  isTruthyEnv(noRevealVal),
		Rand:      a.Rand,
		Presence:  a.ConfirmPresence,
	}); err != nil {
		return a.errorf("%v", err)
	}

	_, _ = fmt.Fprintln(a.Stdout, sec.Value)
	return 0
}

func (a *App) lookupSecret(cf *commonFlags, key string) (secret.Secret, error) {
	if len(cf.files) > 0 {
		target, err := a.resolveSingleStore(cf)
		if err != nil {
			return secret.Secret{}, err
		}
		return target.Get(key)
	}

	stores, err := a.resolveMultiStores(cf)
	if err != nil {
		return secret.Secret{}, err
	}
	// Search from highest precedence (last) to lowest (first).
	for i := len(stores) - 1; i >= 0; i-- {
		sec, err := stores[i].Get(key)
		if err == nil {
			return sec, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return secret.Secret{}, err
		}
	}
	return secret.Secret{}, store.ErrNotFound
}

func (a *App) cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, true)
	jsonOut := fs.Bool("json", false, "output key metadata as JSON (never includes values)")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return a.errorf("list does not accept positional arguments")
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")

	stores, err := a.resolveMultiStores(&cf)
	if err != nil {
		return a.errorf("%v", err)
	}
	entries, err := store.ListAll(stores)
	if err != nil {
		return a.errorf("%v", err)
	}

	if *jsonOut {
		if entries == nil {
			entries = []secret.Entry{}
		}
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(entries); err != nil {
			return a.errorf("encode json: %v", err)
		}
		return 0
	}

	if len(entries) == 0 {
		_, _ = fmt.Fprintln(a.Stdout, "(no secrets found)")
		return 0
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KEY\tLENGTH\tSOURCE")
	for _, e := range entries {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", formatEntryKey(e), formatLength(e.Length), e.Source)
	}
	_ = tw.Flush()
	return 0
}

func formatEntryKey(e secret.Entry) string {
	if e.EnvName != "" && e.EnvName != e.Key {
		return e.Key + " -> " + e.EnvName
	}
	return e.Key
}

func formatLength(n int) string {
	if n == 1 {
		return "1 char"
	}
	return fmt.Sprintf("%d chars", n)
}

func (a *App) cmdRm(args []string) int {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var cf commonFlags
	registerCommonFlags(fs, &cf, false)

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return a.errorf("usage: lok rm [flags] <KEY>")
	}
	key := pos[0]
	if err := secret.ValidateKey(key); err != nil {
		return a.errorf("%v", err)
	}

	cf.namespaceSet = flagWasSet(fs, "namespace", "n")
	target, err := a.resolveSingleStore(&cf)
	if err != nil {
		return a.errorf("%v", err)
	}

	if err := target.Delete(key); err != nil {
		return a.errorf("%v", formatStoreErr(key, err))
	}

	_, _ = fmt.Fprintf(a.Stdout, "Removed %s from %s\n", key, target.Name())
	return 0
}

func (a *App) cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	nsFlag := fs.String("namespace", "", "keyring namespace (defaults to sanitized directory name)")
	fs.StringVar(nsFlag, "n", "", "shorthand for --namespace")
	force := fs.Bool("force", false, "overwrite existing lok.yaml")

	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}

	cwd, err := a.Getwd()
	if err != nil {
		return a.errorf("determine working directory: %v", err)
	}

	targetPath := filepath.Join(cwd, "lok.yaml")
	if info, err := os.Lstat(targetPath); err == nil {
		if !info.Mode().IsRegular() {
			return a.errorf("refusing to write %s: not a regular file (symlink or special file)", targetPath)
		}
		if !*force {
			return a.errorf("%s already exists (use --force to overwrite)", targetPath)
		}
	}

	ns := *nsFlag
	if ns == "" {
		ns = sanitizeNamespace(filepath.Base(cwd))
	}
	if err := secret.ValidateNamespace(ns); err != nil {
		return a.errorf("%v", err)
	}

	var b strings.Builder
	b.WriteString("# lok project configuration (never store secret values here)\n")
	fmt.Fprintf(&b, "namespace: %s\n", ns)
	b.WriteString("keyring: true\n")

	if _, err := os.Stat(filepath.Join(cwd, ".env")); err == nil {
		b.WriteString("files:\n")
		b.WriteString("  - path: .env\n")
		b.WriteString("    optional: true\n")
	} else {
		b.WriteString("# files:\n")
		b.WriteString("#   - path: .env\n")
		b.WriteString("#     optional: true\n")
	}

	if err := writeNewConfig(targetPath, []byte(b.String()), *force); err != nil {
		return a.errorf("write %s: %v", targetPath, err)
	}
	// The file holds only lok-generated content, so creating it is the approval.
	if err := a.approveConfig(targetPath); err != nil {
		return a.errorf("%v", err)
	}
	_, _ = fmt.Fprintf(a.Stdout, "Created %s (namespace: %s)\n", targetPath, ns)
	return 0
}

func (a *App) approveConfig(path string) error {
	cfg, err := config.LoadDiscovered(path)
	if err != nil {
		return err
	}
	allowList, err := a.allowList()
	if err != nil {
		return err
	}
	return allowList.Allow(cfg.Path, cfg.Digest)
}

// cmdAllow approves the discovered (or given) lok.yaml after a human reviews what it loads.
// Approval requires a TTY so a non-interactive agent cannot trust repository content itself.
func (a *App) cmdAllow(args []string) int {
	fs := flag.NewFlagSet("allow", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	revoke := fs.Bool("revoke", false, "remove the approval instead of granting it")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		return a.errorf("usage: lok allow [--revoke] [path/to/lok.yaml]")
	}

	path := fs.Arg(0)
	if path == "" {
		cwd, err := a.Getwd()
		if err != nil {
			return a.errorf("determine working directory: %v", err)
		}
		if path, err = config.Discover(cwd); err != nil {
			return a.errorf("%v", err)
		}
		if path == "" {
			return a.errorf("no lok.yaml found from %s up to the repository root or $HOME", cwd)
		}
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return a.errorf("resolve %q: %v", path, err)
	}
	allowList, err := a.allowList()
	if err != nil {
		return a.errorf("%v", err)
	}

	if *revoke {
		if err := allowList.Revoke(absPath); err != nil {
			return a.errorf("%v", err)
		}
		_, _ = fmt.Fprintf(a.Stdout, "Revoked approval of %s\n", absPath)
		return 0
	}

	if !a.IsTTY() {
		return a.errorf("approving %s requires an interactive terminal; review the file and run `lok allow` yourself", absPath)
	}
	cfg, err := config.LoadDiscovered(absPath)
	if err != nil {
		return a.errorf("%v", err)
	}
	a.printConfigSummary(cfg)
	_, _ = fmt.Fprint(a.Stderr, "Allow lok to load secrets as configured above? [y/N]: ")
	line, _ := bufio.NewReader(a.Stdin).ReadString('\n')
	if ans := strings.ToLower(strings.TrimSpace(line)); ans != "y" && ans != "yes" {
		return a.errorf("not approved")
	}
	if err := allowList.Allow(cfg.Path, cfg.Digest); err != nil {
		return a.errorf("%v", err)
	}
	_, _ = fmt.Fprintf(a.Stdout, "Approved %s\n", cfg.Path)
	return 0
}

func (a *App) printConfigSummary(cfg *config.Config) {
	w := a.Stderr
	_, _ = fmt.Fprintf(w, "Config: %q\n  namespace: %s\n  keyring: %v\n", cfg.Path, cfg.Namespace, cfg.KeyringEnabled())
	if len(cfg.Files) == 0 {
		_, _ = fmt.Fprintln(w, "  files: (none)")
	}
	for _, f := range cfg.Files {
		_, _ = fmt.Fprintf(w, "  file: %q", f.ResolvedPath)
		if f.Optional {
			_, _ = fmt.Fprint(w, " (optional)")
		}
		if len(f.Include) > 0 {
			_, _ = fmt.Fprintf(w, " include=%q", f.Include)
		}
		if len(f.Exclude) > 0 {
			_, _ = fmt.Fprintf(w, " exclude=%q", f.Exclude)
		}
		_, _ = fmt.Fprintln(w)
	}
}

// writeNewConfig creates path exclusively (O_EXCL never follows a symlink, even a dangling
// one); with overwrite it first removes the regular file the caller already checked.
func writeNewConfig(path string, data []byte, overwrite bool) error {
	if overwrite {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // lok.yaml in the working directory; O_EXCL refuses symlinks
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func flagWasSet(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		for _, n := range names {
			if f.Name == n {
				found = true
			}
		}
	})
	return found
}

func sanitizeNamespace(base string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	ns := strings.Trim(b.String(), "-_.")
	for strings.Contains(ns, "..") {
		ns = strings.ReplaceAll(ns, "..", ".")
	}
	if len(ns) > 64 {
		ns = ns[:64]
	}
	if err := secret.ValidateNamespace(ns); err != nil {
		return secret.DefaultNamespace
	}
	return ns
}
