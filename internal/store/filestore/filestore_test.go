package filestore_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MrZeack/lok/internal/store"
	"github.com/MrZeack/lok/internal/store/filestore"
)

func TestDetectFormat(t *testing.T) {
	cases := map[string]filestore.Format{
		".env":             filestore.FormatEnv,
		".env.local":       filestore.FormatEnv,
		"prod.env":         filestore.FormatEnv,
		"secrets.json":     filestore.FormatJSON,
		"config.yaml":      filestore.FormatYAML,
		"config.yml":       filestore.FormatYAML,
		"settings.ini":     filestore.FormatINI,
		"app.cfg":          filestore.FormatINI,
		"/path/to/.env.ci": filestore.FormatEnv,
	}
	for path, want := range cases {
		got, err := filestore.DetectFormat(path)
		if err != nil {
			t.Fatalf("DetectFormat(%q) error: %v", path, err)
		}
		if got != want {
			t.Errorf("DetectFormat(%q) = %q, want %q", path, got, want)
		}
	}
	if _, err := filestore.DetectFormat("secrets.txt"); err == nil {
		t.Fatalf("expected error for unsupported extension")
	}
}

func TestEnvFileRoundTripPreservesCommentsAndOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	initial := strings.Join([]string{
		"# Database configuration",
		"DB_HOST=localhost # inline comment",
		`export DB_PASS="old\"pass"`,
		"SINGLE='literal $val # not comment'",
		"",
		"EMPTY=",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := filestore.New(filestore.Options{Path: path})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	got, err := s.Get("DB_PASS")
	if err != nil {
		t.Fatalf("Get DB_PASS: %v", err)
	}
	if got.Value != `old"pass` || got.EnvName != "DB_PASS" {
		t.Fatalf("got = %+v", got)
	}

	single, err := s.Get("SINGLE")
	if err != nil {
		t.Fatalf("Get SINGLE: %v", err)
	}
	if single.Value != "literal $val # not comment" {
		t.Fatalf("SINGLE = %q", single.Value)
	}

	host, err := s.Get("DB_HOST")
	if err != nil {
		t.Fatalf("Get DB_HOST: %v", err)
	}
	if host.Value != "localhost" {
		t.Fatalf("DB_HOST = %q, want localhost", host.Value)
	}

	// Update existing key and add a new key with special chars.
	if err := s.Set("DB_PASS", "new secret #1"); err != nil {
		t.Fatalf("Set DB_PASS: %v", err)
	}
	if err := s.Set("API_KEY", "sk_live_abc123456789"); err != nil {
		t.Fatalf("Set API_KEY: %v", err)
	}

	rawAfter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(rawAfter)
	if !strings.Contains(content, "# Database configuration") {
		t.Fatalf("comment was lost:\n%s", content)
	}
	if !strings.Contains(content, "export DB_PASS=") {
		t.Fatalf("export prefix was lost:\n%s", content)
	}

	updated, err := s.Get("DB_PASS")
	if err != nil || updated.Value != "new secret #1" {
		t.Fatalf("re-read DB_PASS = (%q, %v)", updated.Value, err)
	}

	if err := s.Delete("EMPTY"); err != nil {
		t.Fatalf("Delete EMPTY: %v", err)
	}
	if _, err := s.Get("EMPTY"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	entries, err := s.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("len(entries) = %d, want 4 (%+v)", len(entries), entries)
	}
	byKey := map[string]int{}
	for _, e := range entries {
		byKey[e.Key] = e.Length
	}
	if byKey["API_KEY"] != len("sk_live_abc123456789") {
		t.Fatalf("API_KEY length = %d, want %d", byKey["API_KEY"], len("sk_live_abc123456789"))
	}
	if byKey["DB_PASS"] != len("new secret #1") {
		t.Fatalf("DB_PASS length = %d, want %d", byKey["DB_PASS"], len("new secret #1"))
	}
}

func TestJSONNestedKeysRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.json")

	s, err := filestore.New(filestore.Options{Path: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Create new JSON file with nested keys.
	if err := s.Set("db.password", "s3cr3t_db_val"); err != nil {
		t.Fatalf("Set db.password: %v", err)
	}
	if err := s.Set("auth.oauth.client_secret", "oauth_val_12345"); err != nil {
		t.Fatalf("Set nested: %v", err)
	}
	if err := s.Set("API_KEY", "flat_key_9999"); err != nil {
		t.Fatalf("Set flat: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("new file permissions = %o, want 0600", perm)
		}
	}

	sec, err := s.Get("db.password")
	if err != nil {
		t.Fatalf("Get db.password: %v", err)
	}
	if sec.Value != "s3cr3t_db_val" || sec.EnvName != "DB_PASSWORD" {
		t.Fatalf("got = (%q, %q)", sec.Value, sec.EnvName)
	}

	all, err := s.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("len(LoadAll) = %d, want 3", len(all))
	}

	if err := s.Delete("auth.oauth.client_secret"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get("auth.oauth.client_secret"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := s.Get("db.password"); err != nil {
		t.Fatalf("sibling key should remain: %v", err)
	}
}

func TestYAMLPreservesCommentsAndSupportsNestedKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	initial := `# App secrets
db:
  # Primary DB password
  password: initial_password_123
  host: db.local
api_token: tok_original_999
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := filestore.New(filestore.Options{Path: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	got, err := s.Get("db.password")
	if err != nil {
		t.Fatalf("Get db.password: %v", err)
	}
	if got.Value != "initial_password_123" || got.EnvName != "DB_PASSWORD" {
		t.Fatalf("got = %+v", got)
	}

	if err := s.Set("db.password", "rotated_password_456"); err != nil {
		t.Fatalf("Set db.password: %v", err)
	}
	if err := s.Set("stripe.secret_key", "sk_live_yaml_12345"); err != nil {
		t.Fatalf("Set stripe.secret_key: %v", err)
	}

	rawAfter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawAfter), "# Primary DB password") {
		t.Fatalf("YAML comment was lost:\n%s", string(rawAfter))
	}

	got2, err := s.Get("stripe.secret_key")
	if err != nil || got2.Value != "sk_live_yaml_12345" || got2.EnvName != "STRIPE_SECRET_KEY" {
		t.Fatalf("re-read stripe.secret_key = (%+v, %v)", got2, err)
	}

	if err := s.Delete("api_token"); err != nil {
		t.Fatalf("Delete api_token: %v", err)
	}
	if _, err := s.Get("api_token"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestINISectionsAndDefaultPreservesComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.ini")
	initial := `; Global comment
global_token = gtok_123456

[database]
# Database secret
password = init_db_secret
user = app
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := filestore.New(filestore.Options{Path: path})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	got, err := s.Get("database.password")
	if err != nil {
		t.Fatalf("Get database.password: %v", err)
	}
	if got.Value != "init_db_secret" || got.EnvName != "DATABASE_PASSWORD" {
		t.Fatalf("got = %+v", got)
	}

	if err := s.Set("database.password", "new_db_secret_789"); err != nil {
		t.Fatalf("Set database.password: %v", err)
	}
	if err := s.Set("redis.auth", "redis_pass_999"); err != nil {
		t.Fatalf("Set redis.auth: %v", err)
	}
	if err := s.Delete("global_token"); err != nil {
		t.Fatalf("Delete global_token: %v", err)
	}

	rawAfter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(rawAfter)
	if !strings.Contains(text, "; Global comment") || !strings.Contains(text, "# Database secret") {
		t.Fatalf("INI comments were lost:\n%s", text)
	}

	r, err := s.Get("redis.auth")
	if err != nil || r.Value != "redis_pass_999" || r.EnvName != "REDIS_AUTH" {
		t.Fatalf("redis.auth = (%+v, %v)", r, err)
	}
}

func TestIncludeExcludeAndOptionalMissingFile(t *testing.T) {
	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.env")

	optStore, err := filestore.New(filestore.Options{Path: missingPath, Optional: true})
	if err != nil {
		t.Fatalf("New optional: %v", err)
	}
	if entries, err := optStore.List(); err != nil || len(entries) != 0 {
		t.Fatalf("optional missing List = (%+v, %v)", entries, err)
	}
	if all, err := optStore.LoadAll(); err != nil || len(all) != 0 {
		t.Fatalf("optional missing LoadAll = (%+v, %v)", all, err)
	}

	reqStore, err := filestore.New(filestore.Options{Path: missingPath, Optional: false})
	if err != nil {
		t.Fatalf("New required: %v", err)
	}
	if _, err := reqStore.LoadAll(); err == nil {
		t.Fatalf("expected error for missing required file")
	}

	cfgPath := filepath.Join(dir, "app.yaml")
	if err := os.WriteFile(cfgPath, []byte("db:\n  host: localhost\n  password: secret_pw\nauth:\n  token: secret_tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	filtered, err := filestore.New(filestore.Options{
		Path:    cfgPath,
		Include: []string{"db.*", "auth.token"},
		Exclude: []string{"db.host"},
	})
	if err != nil {
		t.Fatalf("New filtered: %v", err)
	}
	entries, err := filtered.List()
	if err != nil {
		t.Fatalf("List filtered: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("filtered entries = %+v, want 2", entries)
	}
}

func TestFilestoreEdgeCasesAndErrorHandling(t *testing.T) {
	dir := t.TempDir()

	// Format parsing errors and explicit format override.
	if _, err := filestore.ParseFormat("toml"); err == nil {
		t.Fatalf("expected error for unsupported format")
	}
	customPath := filepath.Join(dir, "custom.secrets")
	s, err := filestore.New(filestore.Options{Path: customPath, Format: filestore.FormatEnv})
	if err != nil {
		t.Fatalf("explicit FormatEnv failed: %v", err)
	}
	if err := s.Set("MULTILINE", "line1\nline2\t\"q\"\\b"); err != nil {
		t.Fatalf("Set multiline: %v", err)
	}
	got, err := s.Get("MULTILINE")
	if err != nil || got.Value != "line1\nline2\t\"q\"\\b" {
		t.Fatalf("multiline round-trip = (%q, %v)", got.Value, err)
	}
	if err := s.Delete("NON_EXISTENT"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing key, got %v", err)
	}

	// JSON scalar collision when trying to descend into non-object.
	jsonPath := filepath.Join(dir, "conflict.json")
	if err := os.WriteFile(jsonPath, []byte(`{"db": "not-an-object", "port": 5432, "tls": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	js, err := filestore.New(filestore.Options{Path: jsonPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := js.Set("db.password", "fail"); err == nil {
		t.Fatalf("expected error descending into JSON string scalar")
	}
	allJSON, err := js.LoadAll()
	if err != nil || len(allJSON) != 3 {
		t.Fatalf("expected string/number/bool scalars loaded, got (%+v, %v)", allJSON, err)
	}

	// YAML empty file creation and invalid scalar root.
	yamlPath := filepath.Join(dir, "new.yml")
	ys, err := filestore.New(filestore.Options{Path: yamlPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := ys.Set("nested.key", "val_123456"); err != nil {
		t.Fatalf("Set on new YAML: %v", err)
	}
	if got, err := ys.Get("nested.key"); err != nil || got.Value != "val_123456" {
		t.Fatalf("Get on new YAML: (%+v, %v)", got, err)
	}

	// INI inserting a new key into a middle section and quoted values.
	iniPath := filepath.Join(dir, "sections.ini")
	if err := os.WriteFile(iniPath, []byte("[first]\na = 1\n\n[second]\nb = \"quoted # value\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	is, err := filestore.New(filestore.Options{Path: iniPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := is.Set("first.extra", "val with # hash"); err != nil {
		t.Fatalf("Set middle section INI: %v", err)
	}
	if got, err := is.Get("first.extra"); err != nil || got.Value != "val with # hash" {
		t.Fatalf("Get middle section INI: (%+v, %v)", got, err)
	}
	if got, err := is.Get("second.b"); err != nil || got.Value != "quoted # value" {
		t.Fatalf("Get quoted INI: (%+v, %v)", got, err)
	}
	if err := is.Delete("second.missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing INI key, got %v", err)
	}
}

func TestWritesRefuseSymlinksAndNeverWidenPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks and permissions")
	}
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.env")
	if err := os.WriteFile(outside, []byte("PUBLIC=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".env")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	s, err := filestore.New(filestore.Options{Path: link})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("API_KEY", "secret_through_link"); err == nil {
		t.Fatalf("Set through symlink should fail")
	}
	if err := s.Delete("PUBLIC"); err == nil {
		t.Fatalf("Delete through symlink should fail")
	}
	if data, _ := os.ReadFile(outside); string(data) != "PUBLIC=1\n" {
		t.Fatalf("symlink target modified: %q", data)
	}

	shared := filepath.Join(dir, "shared.env")
	if err := os.WriteFile(shared, []byte("PUBLIC=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o664); err != nil {
		t.Fatal(err)
	}
	s, err = filestore.New(filestore.Options{Path: shared})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("API_KEY", "secret_value_123"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	info, err := os.Stat(shared)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %v, want 0600", perm)
	}
}

func TestEnvValuesRoundTripAndAreSafeToSourceFromShell(t *testing.T) {
	values := []string{
		"plain_value-1.2:3@4+5,6=7%8/9",
		"a`id`b",
		"x$(id)y",
		"p;q|r&s<t>u(v)w{x}y*z?[!]~",
		"has 'single' and $HOME and `id` and \"double\" and \\back",
		"multi\nline\tvalue",
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "shell.env")
	s, err := filestore.New(filestore.Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if err := s.Set("VAL", v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
		got, err := s.Get("VAL")
		if err != nil || got.Value != v {
			t.Fatalf("round trip %q = %q, %v", v, got.Value, err)
		}
		if runtime.GOOS == "windows" || strings.ContainsAny(v, "\n\r") {
			continue
		}
		out, err := exec.Command("sh", "-c", `. "$1" && printf %s "$VAL"`, "sh", path).CombinedOutput()
		if err != nil || string(out) != v {
			t.Fatalf("sourcing %q from sh = %q, %v", v, out, err)
		}
	}
}

func TestParseFormatAllVariants(t *testing.T) {
	cases := map[string]filestore.Format{
		"":       "",
		"env":    filestore.FormatEnv,
		" JSON ": filestore.FormatJSON,
		"yaml":   filestore.FormatYAML,
		"YML":    filestore.FormatYAML,
		"ini":    filestore.FormatINI,
		"Cfg":    filestore.FormatINI,
	}
	for raw, want := range cases {
		got, err := filestore.ParseFormat(raw)
		if err != nil {
			t.Fatalf("ParseFormat(%q) unexpected error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("ParseFormat(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, err := filestore.ParseFormat("xml"); err == nil {
		t.Fatalf("expected error for unsupported format xml")
	}
}

func TestStoreValidationAndMissingFiles(t *testing.T) {
	dir := t.TempDir()

	if _, err := filestore.New(filestore.Options{Path: "   "}); err == nil {
		t.Fatalf("expected error for empty path")
	}
	if _, err := filestore.New(filestore.Options{Path: filepath.Join(dir, "bad.txt")}); err == nil {
		t.Fatalf("expected error for unsupported extension")
	}
	if _, err := filestore.New(filestore.Options{Path: filepath.Join(dir, ".env"), Format: "xml"}); err == nil {
		t.Fatalf("expected error for invalid explicit format")
	}

	missing, err := filestore.New(filestore.Options{Path: filepath.Join(dir, "missing.env")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missing.Get("API_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get on missing file = %v, want ErrNotFound", err)
	}
	if err := missing.Delete("API_KEY"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Delete on missing file = %v, want ErrNotFound", err)
	}
	if _, err := missing.Get("bad..key"); err == nil {
		t.Fatalf("expected key validation error on Get")
	}
	if err := missing.Set("bad..key", "v"); err == nil {
		t.Fatalf("expected key validation error on Set")
	}
	if err := missing.Delete("bad..key"); err == nil {
		t.Fatalf("expected key validation error on Delete")
	}

	excludedPath := filepath.Join(dir, "excluded.env")
	if err := os.WriteFile(excludedPath, []byte("SECRET=secret_value_1234\nSKIP=skip_val\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	filtered, err := filestore.New(filestore.Options{
		Path:    excludedPath,
		Exclude: []string{"SKIP"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filtered.Get("SKIP"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Get on excluded key = %v, want ErrNotFound", err)
	}

	// Directory path as target fails safely as non-regular file.
	dirTarget := filepath.Join(dir, "sub.env")
	if err := os.MkdirAll(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	ds, err := filestore.New(filestore.Options{Path: dirTarget})
	if err != nil {
		t.Fatal(err)
	}
	if err := ds.Set("A", "val"); err == nil {
		t.Fatalf("expected error writing to directory path")
	}
}

func TestDriverErrorAndEdgePaths(t *testing.T) {
	dir := t.TempDir()

	// .env edge and error cases
	for _, bad := range []string{
		"NO_EQUALS_SIGN\n",
		"=missing_key\n",
		"BAD_SINGLE='unterminated\n",
		"BAD_DOUBLE=\"unterminated\n",
	} {
		p := filepath.Join(dir, "bad.env")
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := filestore.New(filestore.Options{Path: p})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadAll(); err == nil {
			t.Fatalf("expected .env parse error for %q", bad)
		}
	}

	envPath := filepath.Join(dir, "dup.env")
	if err := os.WriteFile(envPath, []byte("DUP=first\nDUP=\"second\\r\\\\line\\n\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	es, err := filestore.New(filestore.Options{Path: envPath})
	if err != nil {
		t.Fatal(err)
	}
	gotEnv, err := es.Get("DUP")
	if err != nil || gotEnv.Value != "second\r\\line\n" {
		t.Fatalf("DUP = (%q, %v)", gotEnv.Value, err)
	}
	if err := es.Delete("DUP"); err != nil {
		t.Fatalf("Delete last .env key: %v", err)
	}
	if raw, err := os.ReadFile(envPath); err != nil || len(raw) != 0 {
		t.Fatalf("expected empty .env after deleting last key, got (%q, %v)", string(raw), err)
	}

	// .json edge and error cases
	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{invalid`), 0o600); err != nil {
		t.Fatal(err)
	}
	bjs, _ := filestore.New(filestore.Options{Path: badJSON})
	if _, err := bjs.LoadAll(); err == nil {
		t.Fatalf("expected JSON load error")
	}
	if err := bjs.Set("a", "1"); err == nil {
		t.Fatalf("expected JSON set error")
	}
	if err := bjs.Delete("a"); err == nil {
		t.Fatalf("expected JSON delete error")
	}

	emptyJSON := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyJSON, []byte("   "), 0o600); err != nil {
		t.Fatal(err)
	}
	ejs, _ := filestore.New(filestore.Options{Path: emptyJSON})
	if all, err := ejs.LoadAll(); err != nil || len(all) != 0 {
		t.Fatalf("empty JSON LoadAll = (%+v, %v)", all, err)
	}
	if err := ejs.Delete("missing.nested"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty JSON Delete = %v, want ErrNotFound", err)
	}
	if err := os.WriteFile(emptyJSON, []byte(`{"scalar":"val"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ejs.Delete("scalar.child"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("non-object JSON parent Delete = %v, want ErrNotFound", err)
	}

	// .yaml edge and error cases
	badYAML := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("[\n  unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bys, _ := filestore.New(filestore.Options{Path: badYAML})
	if _, err := bys.LoadAll(); err == nil {
		t.Fatalf("expected YAML load error")
	}
	if err := bys.Set("a", "1"); err == nil {
		t.Fatalf("expected YAML set error")
	}
	if err := bys.Delete("a"); err == nil {
		t.Fatalf("expected YAML delete error")
	}

	seqYAML := filepath.Join(dir, "seq.yaml")
	if err := os.WriteFile(seqYAML, []byte("- item1\n- item2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sys, _ := filestore.New(filestore.Options{Path: seqYAML})
	if _, err := sys.LoadAll(); err == nil {
		t.Fatalf("expected error for non-mapping YAML root")
	}

	nullYAML := filepath.Join(dir, "null.yaml")
	if err := os.WriteFile(nullYAML, []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nys, _ := filestore.New(filestore.Options{Path: nullYAML})
	if all, err := nys.LoadAll(); err != nil || len(all) != 0 {
		t.Fatalf("null YAML LoadAll = (%+v, %v)", all, err)
	}
	if err := nys.Delete("missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("null YAML Delete = %v, want ErrNotFound", err)
	}
	if err := nys.Set("db.pass", "abc_1234"); err != nil {
		t.Fatalf("null YAML Set failed: %v", err)
	}
	if err := nys.Set("db.pass.sub", "fail"); err == nil {
		t.Fatalf("expected error descending into YAML scalar")
	}
	if err := nys.Delete("db.pass.sub"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting through YAML scalar, got %v", err)
	}

	// .ini edge and error cases
	for _, bad := range []string{
		"[unclosed\n",
		"[]\n",
		"NO_DELIMITER_LINE\n",
	} {
		p := filepath.Join(dir, "bad.ini")
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		is, _ := filestore.New(filestore.Options{Path: p})
		if _, err := is.LoadAll(); err == nil {
			t.Fatalf("expected INI error for %q", bad)
		}
	}

	newINI := filepath.Join(dir, "fresh.ini")
	fis, _ := filestore.New(filestore.Options{Path: newINI})
	if err := fis.Set("top", ""); err != nil {
		t.Fatalf("Set empty top-level INI: %v", err)
	}
	if err := fis.Delete("top"); err != nil {
		t.Fatalf("Delete last INI key: %v", err)
	}
	if raw, err := os.ReadFile(newINI); err != nil || len(raw) != 0 {
		t.Fatalf("expected empty INI after deleting last key, got (%q, %v)", string(raw), err)
	}

	secINI := filepath.Join(dir, "fresh-sec.ini")
	sis, _ := filestore.New(filestore.Options{Path: secINI})
	if err := sis.Set("auth.token", " tok_with_spaces "); err != nil {
		t.Fatalf("Set section on empty INI: %v", err)
	}
	if got, err := sis.Get("auth.token"); err != nil || got.Value != " tok_with_spaces " {
		t.Fatalf("Get spaced INI = (%q, %v)", got.Value, err)
	}

	colonINI := filepath.Join(dir, "colon.ini")
	if err := os.WriteFile(colonINI, []byte("[sec]\nk : first\nk : 'single_val'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cis, _ := filestore.New(filestore.Options{Path: colonINI})
	if got, err := cis.Get("sec.k"); err != nil || got.Value != "single_val" {
		t.Fatalf("duplicate/single-quoted INI = (%q, %v)", got.Value, err)
	}
	if err := cis.Set("sec.k", "updated_val"); err != nil {
		t.Fatalf("update colon INI: %v", err)
	}
	if raw, err := os.ReadFile(colonINI); err != nil || !strings.Contains(string(raw), "k : updated_val") {
		t.Fatalf("colon delimiter not preserved: %q (%v)", string(raw), err)
	}
}

func TestReadsRefuseSpecialFilesAndOversizedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mkfifo is POSIX-only")
	}
	dir := t.TempDir()
	fifo := filepath.Join(dir, "secrets.env")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	s, err := filestore.New(filestore.Options{Path: fifo})
	if err != nil {
		t.Fatal(err)
	}
	ops := map[string]func() error{
		"LoadAll": func() error { _, err := s.LoadAll(); return err },
		"List":    func() error { _, err := s.List(); return err },
		"Get":     func() error { _, err := s.Get("API_KEY"); return err },
		"Set":     func() error { return s.Set("API_KEY", "value-123") },
		"Delete":  func() error { return s.Delete("API_KEY") },
	}
	for name, op := range ops {
		done := make(chan error, 1)
		go func() { done <- op() }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("%s on FIFO: err = %v, want 'not a regular file'", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s blocked reading a FIFO", name)
		}
	}

	big := filepath.Join(dir, "big.env")
	if err := os.WriteFile(big, []byte("A="+strings.Repeat("x", filestore.MaxFileBytes)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bs, err := filestore.New(filestore.Options{Path: big})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bs.LoadAll(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized file: err = %v, want size limit error", err)
	}
}
