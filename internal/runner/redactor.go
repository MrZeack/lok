package runner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/MrZeack/lok/internal/secret"
)

const (
	// MinRedactLen avoids false-positive redaction of tiny non-secret values like "1" or "on".
	MinRedactLen = 4

	// MinEncodedRedactLen is the minimum raw secret length for also redacting base64/URL-encoded forms.
	MinEncodedRedactLen = 6
)

type redactRule struct {
	needle      []byte
	replacement []byte
	envName     string
}

// Redactor is a streaming io.Writer that replaces any occurrence of injected secret values
// (including chunk-split occurrences and encoded variants) with [REDACTED:<ENV_NAME>].
type Redactor struct {
	mu         sync.Mutex
	dst        io.Writer
	rules      []redactRule
	startBytes [256]bool
	buf        []byte
}

// NewRedactor constructs a streaming redactor for the provided secrets.
func NewRedactor(dst io.Writer, secrets []secret.Secret) *Redactor {
	rules := buildRedactRules(secrets)
	r := &Redactor{
		dst:   dst,
		rules: rules,
	}
	for _, rule := range rules {
		if len(rule.needle) > 0 {
			r.startBytes[rule.needle[0]] = true
		}
	}
	return r
}

func buildRedactRules(secrets []secret.Secret) []redactRule {
	sorted := make([]secret.Secret, len(secrets))
	copy(sorted, secrets)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].EnvName < sorted[j].EnvName
	})

	seen := make(map[string]struct{})
	var rules []redactRule

	addRule := func(needle, envName string) {
		if len(needle) < MinRedactLen {
			return
		}
		if _, exists := seen[needle]; exists {
			return
		}
		seen[needle] = struct{}{}
		rules = append(rules, redactRule{
			needle:      []byte(needle),
			replacement: []byte(fmt.Sprintf("[REDACTED:%s]", envName)),
			envName:     envName,
		})
	}

	for _, sec := range sorted {
		val := sec.Value
		if len(val) < MinRedactLen {
			continue
		}
		envName := sec.EnvName
		if envName == "" {
			envName = sec.Key
		}

		addRule(val, envName)
		if len(val) >= MinEncodedRedactLen {
			addRule(base64.StdEncoding.EncodeToString([]byte(val)), envName)
			addRule(base64.RawStdEncoding.EncodeToString([]byte(val)), envName)
			addRule(base64.RawURLEncoding.EncodeToString([]byte(val)), envName)
			addRule(url.QueryEscape(val), envName)
			for _, form := range jsonEscapedForms(val) {
				addRule(form, envName)
			}
			for _, core := range base64Cores(val) {
				addRule(core, envName)
			}
		}
	}

	// Longest needle first so shorter secrets never break longer overlapping secrets.
	sort.Slice(rules, func(i, j int) bool {
		if len(rules[i].needle) != len(rules[j].needle) {
			return len(rules[i].needle) > len(rules[j].needle)
		}
		return rules[i].envName < rules[j].envName
	})
	return rules
}

// minBase64CoreLen keeps embedded-base64 needles long enough to avoid false positives.
const minBase64CoreLen = 8

// jsonEscapedForms returns val as it appears inside a JSON string, with and without
// HTML escaping (Go's default escapes <, > and &), when that differs from val.
func jsonEscapedForms(val string) []string {
	var forms []string
	for _, escapeHTML := range []bool{true, false} {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(val); err != nil {
			continue
		}
		quoted := strings.TrimSpace(buf.String())
		if form := quoted[1 : len(quoted)-1]; form != val {
			forms = append(forms, form)
		}
	}
	return forms
}

// base64Cores returns, for each of the three byte alignments and both alphabets, the
// base64 characters that depend only on val's bytes. They appear in the encoding of any
// payload that contains val, such as "user:" + val in an HTTP Basic auth header.
func base64Cores(val string) []string {
	var cores []string
	for offset := range 3 {
		buf := make([]byte, offset+len(val))
		copy(buf[offset:], val)
		encoded := base64.RawStdEncoding.EncodeToString(buf)
		start := (8*offset + 5) / 6
		end := 8 * (offset + len(val)) / 6
		if end-start < minBase64CoreLen {
			continue
		}
		core := encoded[start:end]
		cores = append(cores, core, strings.NewReplacer("+", "-", "/", "_").Replace(core))
	}
	return cores
}

// Write redacts secret occurrences from p and writes safe bytes immediately to the underlying writer.
func (r *Redactor) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.rules) == 0 {
		return r.dst.Write(p)
	}
	r.buf = append(r.buf, p...)
	if err := r.process(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush processes and writes any remaining buffered bytes. Always call after the child exits.
func (r *Redactor) Flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.buf) == 0 {
		return nil
	}
	return r.process(true)
}

func (r *Redactor) process(flushing bool) error {
	var out []byte
	pos := 0
	n := len(r.buf)

	for pos < n {
		if !r.startBytes[r.buf[pos]] {
			start := pos
			for pos < n && !r.startBytes[r.buf[pos]] {
				pos++
			}
			out = append(out, r.buf[start:pos]...)
			continue
		}

		rem := r.buf[pos:]
		matched := false
		holdForMore := false

		for _, rule := range r.rules {
			if len(rem) >= len(rule.needle) {
				if bytes.HasPrefix(rem, rule.needle) {
					out = append(out, rule.replacement...)
					pos += len(rule.needle)
					matched = true
					break
				}
			} else if !flushing && bytes.HasPrefix(rule.needle, rem) {
				// Current tail could still complete a longer secret in the next Write chunk.
				holdForMore = true
				break
			}
		}

		if holdForMore {
			break
		}
		if !matched {
			out = append(out, r.buf[pos])
			pos++
		}
	}

	if len(out) > 0 {
		if _, err := r.dst.Write(out); err != nil {
			return err
		}
	}

	if pos >= n {
		r.buf = r.buf[:0]
	} else if pos > 0 {
		remaining := copy(r.buf, r.buf[pos:])
		r.buf = r.buf[:remaining]
	}
	return nil
}
