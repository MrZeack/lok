package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/MrZeack/lok"
	"github.com/MrZeack/lok/internal/config"
	"github.com/MrZeack/lok/internal/reveal"
	"github.com/MrZeack/lok/internal/secret"
	"github.com/MrZeack/lok/internal/store"
	"github.com/MrZeack/lok/internal/store/filestore"
	"github.com/MrZeack/lok/internal/store/keyring"
)

// App encapsulates CLI dependencies for deterministic testing and clean composition.
type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	KeyringProvider keyring.Provider
	Getwd           func() (string, error)
	IsTTY           func() bool
	ReadPassword    func() ([]byte, error)
	Environ         func() []string
	LookupEnv       func(string) (string, bool)
	Rand            io.Reader
	// ConfirmPresence shows the native OS approval dialog for --reveal; nil fails closed.
	ConfirmPresence func(key, source string) error
	// AllowListPath locates the approvals of discovered lok.yaml files (see `lok allow`).
	AllowListPath func() (string, error)
}

// NewDefaultApp returns an App wired to real OS streams, terminal, and OS keyring.
func NewDefaultApp() *App {
	return &App{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		KeyringProvider: keyring.SystemProvider{},
		Getwd:           os.Getwd,
		IsTTY: func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
		},
		ReadPassword: func() ([]byte, error) {
			return term.ReadPassword(int(os.Stdin.Fd()))
		},
		Environ:         os.Environ,
		LookupEnv:       os.LookupEnv,
		ConfirmPresence: reveal.OSPresence,
		AllowListPath:   config.DefaultAllowListPath,
	}
}

func (a *App) initDefaults() {
	if a.Stdin == nil {
		a.Stdin = os.Stdin
	}
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}
	if a.KeyringProvider == nil {
		a.KeyringProvider = keyring.SystemProvider{}
	}
	if a.Getwd == nil {
		a.Getwd = os.Getwd
	}
	if a.IsTTY == nil {
		a.IsTTY = func() bool { return false }
	}
	if a.Environ == nil {
		a.Environ = os.Environ
	}
	if a.LookupEnv == nil {
		a.LookupEnv = os.LookupEnv
	}
	if a.AllowListPath == nil {
		a.AllowListPath = config.DefaultAllowListPath
	}
}

type commonFlags struct {
	namespace    string
	namespaceSet bool
	files        []string
	format       string
	configPath   string
	noConfig     bool
	noKeyring    bool
	keyringOn    bool
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func registerCommonFlags(fs *flag.FlagSet, cf *commonFlags, allowMultiFile bool) {
	fs.StringVar(&cf.namespace, "namespace", "", "keyring namespace (default from lok.yaml or 'default')")
	fs.StringVar(&cf.namespace, "n", "", "shorthand for --namespace")
	if allowMultiFile {
		fs.Var((*stringSliceFlag)(&cf.files), "file", "config file source (.env, .json, .yaml, .ini); repeatable")
		fs.Var((*stringSliceFlag)(&cf.files), "f", "shorthand for --file")
	} else {
		var single string
		fs.Func("file", "target config file (.env, .json, .yaml, .ini)", func(v string) error {
			single = v
			cf.files = []string{single}
			return nil
		})
		fs.Func("f", "shorthand for --file", func(v string) error {
			single = v
			cf.files = []string{single}
			return nil
		})
	}
	fs.StringVar(&cf.format, "format", "", "explicit file format override (env, json, yaml, ini)")
	fs.StringVar(&cf.configPath, "config", "", "explicit path to lok.yaml")
	fs.StringVar(&cf.configPath, "c", "", "shorthand for --config")
	fs.BoolVar(&cf.noConfig, "no-config", false, "ignore auto-discovered lok.yaml")
	fs.BoolVar(&cf.noKeyring, "no-keyring", false, "disable OS keyring source")
	fs.BoolVar(&cf.keyringOn, "keyring", false, "explicitly include OS keyring source")
}

// Run parses CLI arguments and executes the selected command, returning the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	a.initDefaults()

	if len(args) == 0 {
		a.printUsage(a.Stdout)
		return 0
	}

	// Fast top-level version/help checks.
	switch args[0] {
	case "-v", "--version", "version":
		_, _ = fmt.Fprintf(a.Stdout, "lok %s\n", lok.Version())
		return 0
	case "-h", "--help", "help":
		a.printUsage(a.Stdout)
		return 0
	}

	// Check for shorthand command execution: `lok [flags] -- <cmd> [args...]`.
	if dashIdx := indexOf(args, "--"); dashIdx >= 0 {
		before := args[:dashIdx]
		if len(before) == 0 || strings.HasPrefix(before[0], "-") {
			return a.cmdRun(ctx, args)
		}
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "run":
		return a.cmdRun(ctx, rest)
	case "set":
		return a.cmdSet(rest)
	case "gen", "generate":
		return a.cmdGen(rest)
	case "get":
		return a.cmdGet(rest)
	case "list", "ls":
		return a.cmdList(rest)
	case "rm", "delete", "unset":
		return a.cmdRm(rest)
	case "init":
		return a.cmdInit(rest)
	case "allow":
		return a.cmdAllow(rest)
	default:
		_, _ = fmt.Fprintf(a.Stderr, "lok: unknown command %q (use `lok -- <cmd>` to run a command, or `lok help`)\n", sub)
		return 2
	}
}

func (a *App) loadConfig(cf *commonFlags) (*config.Config, bool, error) {
	if cf.noConfig {
		return config.Default(), false, nil
	}
	if cf.configPath != "" {
		cfg, err := config.Load(cf.configPath)
		return cfg, true, err
	}
	cwd, err := a.Getwd()
	if err != nil {
		return nil, false, fmt.Errorf("determine working directory: %w", err)
	}
	discovered, err := config.Discover(cwd)
	if err != nil {
		return nil, false, err
	}
	if discovered == "" {
		return config.Default(), false, nil
	}
	cfg, err := config.LoadDiscovered(discovered)
	if err != nil {
		return nil, false, err
	}
	allowList, err := a.allowList()
	if err != nil {
		return nil, false, err
	}
	ok, err := allowList.IsAllowed(cfg.Path, cfg.Digest)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, fmt.Errorf("%s is not approved (new or changed since approval); review it and run `lok allow` in a terminal, or pass --no-config or -c <path>", cfg.Path)
	}
	return cfg, true, nil
}

func (a *App) allowList() (config.AllowList, error) {
	p, err := a.AllowListPath()
	if err != nil {
		return config.AllowList{}, err
	}
	return config.AllowList{Path: p}, nil
}

func (a *App) resolveNamespace(cf *commonFlags, cfg *config.Config) string {
	if cf.namespace != "" {
		return cf.namespace
	}
	if cfg != nil && cfg.Namespace != "" {
		return cfg.Namespace
	}
	return secret.DefaultNamespace
}

func (a *App) resolveSingleStore(cf *commonFlags) (store.Store, error) {
	if len(cf.files) > 0 {
		format, err := filestore.ParseFormat(cf.format)
		if err != nil {
			return nil, err
		}
		return filestore.New(filestore.Options{
			Path:   cf.files[0],
			Format: format,
		})
	}
	cfg, _, err := a.loadConfig(cf)
	if err != nil {
		return nil, err
	}
	ns := a.resolveNamespace(cf, cfg)
	return keyring.New(ns, a.KeyringProvider)
}

func (a *App) resolveMultiStores(cf *commonFlags) ([]store.Store, error) {
	cfg, hasConfig, err := a.loadConfig(cf)
	if err != nil {
		return nil, err
	}

	var stores []store.Store

	// 1. Project lok.yaml files (when no explicit -f overrides them, or always before -f?
	// Explicit -f targets those files directly unless --config was also provided).
	includeConfigFiles := len(cf.files) == 0 || cf.configPath != ""
	if includeConfigFiles && hasConfig {
		for _, f := range cfg.Files {
			format, err := filestore.ParseFormat(f.Format)
			if err != nil {
				return nil, err
			}
			fs, err := filestore.New(filestore.Options{
				Path:     f.ResolvedPath,
				Format:   format,
				Optional: f.Optional,
				Include:  f.Include,
				Exclude:  f.Exclude,
			})
			if err != nil {
				return nil, err
			}
			stores = append(stores, fs)
		}
	}

	// 2. Explicit CLI -f/--file sources.
	cliFormat, err := filestore.ParseFormat(cf.format)
	if err != nil {
		return nil, err
	}
	for _, p := range cf.files {
		fs, err := filestore.New(filestore.Options{
			Path:   p,
			Format: cliFormat,
		})
		if err != nil {
			return nil, err
		}
		stores = append(stores, fs)
	}

	// 3. OS keyring (highest precedence).
	useKeyring := false
	switch {
	case cf.noKeyring:
		useKeyring = false
	case cf.keyringOn || cf.namespaceSet:
		useKeyring = true
	case len(cf.files) > 0 && !hasConfig:
		// Explicit file-only invocation works cleanly in headless/CI environments without D-Bus/keychain.
		useKeyring = false
	default:
		useKeyring = cfg.KeyringEnabled()
	}

	if useKeyring {
		ns := a.resolveNamespace(cf, cfg)
		ks, err := keyring.New(ns, a.KeyringProvider)
		if err != nil {
			return nil, err
		}
		stores = append(stores, ks)
	}

	return stores, nil
}

func (a *App) errorf(format string, args ...any) int {
	_, _ = fmt.Fprintf(a.Stderr, "lok: "+format+"\n", args...)
	return 1
}

func (a *App) printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `lok %s — AI-agent-safe secrets CLI for OS keyrings and config files

Intended for local development only — not for staging or production secrets;
use a dedicated secrets manager for deployed environments.

Usage:
  lok [flags] -- <command> [args...]     Run command with injected secrets & redacted output
  lok run [flags] -- <command> [args...] Same as above (explicit subcommand)
  lok set [flags] <KEY>                  Store secret (interactive no-echo prompt or stdin)
  lok gen [flags] <KEY>                  Generate & store random secret without printing it
  lok get [flags] <KEY>                  Show masked preview (never raw by default)
  lok get --reveal [flags] <KEY>         Reveal secret (TTY + two confirmations + OS dialog)
  lok list [flags]                       List secret keys and sources without values
  lok rm [flags] <KEY>                   Delete a secret key
  lok init [--force]                     Create (and approve) a starter lok.yaml in current directory
  lok allow [--revoke] [path]            Approve the discovered lok.yaml after review (TTY required)
  lok version                            Print version

Common flags:
  -n, --namespace <name>   OS keyring namespace (default from lok.yaml or "default")
  -f, --file <path>        Config file (.env, .json, .yaml, .yml, .ini); repeatable on run/list
      --format <type>      Override file format (env, json, yaml, ini)
  -c, --config <path>      Path to lok.yaml
      --no-config          Ignore auto-discovered lok.yaml
      --no-keyring         Disable OS keyring source
      --keyring            Explicitly include OS keyring alongside -f files

Security defaults:
  - A discovered lok.yaml is used only after 'lok allow'; any edit needs a new approval.
  - Secret values are never accepted as CLI positional arguments.
  - 'get' always masks values; '--reveal' requires a real TTY, two confirmations and an OS dialog.
  - Set LOK_NO_REVEAL=1 to disable '--reveal' (guards against accidents only).
  - 'run' redacts injected secrets in stdout/stderr as [REDACTED:<KEY>].
`, lok.Version())
}

func indexOf(slice []string, target string) int {
	for i, s := range slice {
		if s == target {
			return i
		}
	}
	return -1
}

// reorderFlags allows flags before or after positional arguments (never touching args after "--").
func reorderFlags(fs *flag.FlagSet, args []string) []string {
	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posPart = append(posPart, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsPart = append(flagsPart, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if f := fs.Lookup(name); f != nil {
					if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							flagsPart = append(flagsPart, args[i])
						}
					}
				}
			}
		} else {
			posPart = append(posPart, arg)
		}
	}
	return append(flagsPart, posPart...)
}

func isTruthyEnv(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func formatStoreErr(key string, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("secret %q not found", key)
	}
	return err
}
