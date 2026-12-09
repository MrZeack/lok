package filestore

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/MrZeack/lok/internal/store"
)

var shellSafeValue = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

type envDriver struct{}

func (envDriver) load(data []byte) ([]kvPair, error) {
	lines := splitLines(string(data))
	index := make(map[string]int)
	var pairs []kvPair

	for lineNo, line := range lines {
		key, val, _, ok, err := parseEnvLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
		}
		if !ok {
			continue
		}
		if pos, exists := index[key]; exists {
			pairs[pos].value = val
		} else {
			index[key] = len(pairs)
			pairs = append(pairs, kvPair{key: key, value: val})
		}
	}
	return pairs, nil
}

func (envDriver) set(data []byte, key, value string) ([]byte, error) {
	encoded := formatEnvValue(value)
	if len(data) == 0 {
		return []byte(key + "=" + encoded + "\n"), nil
	}

	raw := string(data)
	trailingNL := strings.HasSuffix(raw, "\n")
	lines := splitLines(raw)
	replaced := false

	for i, line := range lines {
		k, _, prefix, ok, err := parseEnvLine(line)
		if err != nil || !ok {
			continue
		}
		if k == key {
			lines[i] = prefix + key + "=" + encoded
			replaced = true
		}
	}
	if !replaced {
		lines = append(lines, key+"="+encoded)
	}

	out := strings.Join(lines, "\n")
	if trailingNL || !replaced || len(lines) > 0 {
		out += "\n"
	}
	return []byte(out), nil
}

func (envDriver) del(data []byte, key string) ([]byte, error) {
	raw := string(data)
	lines := splitLines(raw)
	kept := make([]string, 0, len(lines))
	found := false

	for _, line := range lines {
		k, _, _, ok, err := parseEnvLine(line)
		if err == nil && ok && k == key {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	if !found {
		return nil, store.ErrNotFound
	}
	if len(kept) == 0 {
		return []byte(""), nil
	}
	return []byte(strings.Join(kept, "\n") + "\n"), nil
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func parseEnvLine(line string) (key, value, prefix string, ok bool, err error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", "", false, nil
	}

	leadLen := len(line) - len(strings.TrimLeftFunc(line, unicode.IsSpace))
	leading := line[:leadLen]
	rest := line[leadLen:]

	if strings.HasPrefix(rest, "export ") || strings.HasPrefix(rest, "export\t") {
		afterExport := strings.TrimLeftFunc(rest[len("export"):], unicode.IsSpace)
		prefix = leading + "export "
		rest = afterExport
	} else {
		prefix = leading
	}

	eq := strings.IndexByte(rest, '=')
	if eq <= 0 {
		return "", "", "", false, fmt.Errorf("expected KEY=VALUE")
	}

	key = strings.TrimSpace(rest[:eq])
	if key == "" {
		return "", "", "", false, fmt.Errorf("empty key")
	}

	valPart := strings.TrimLeft(rest[eq+1:], " \t")
	val, err := parseEnvValue(valPart)
	if err != nil {
		return "", "", "", false, err
	}
	return key, val, prefix, true, nil
}

func parseEnvValue(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw[0] == '\'' {
		end := strings.IndexByte(raw[1:], '\'')
		if end < 0 {
			return "", fmt.Errorf("unterminated single-quoted value")
		}
		return raw[1 : 1+end], nil
	}
	if raw[0] == '"' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(raw); i++ {
			ch := raw[i]
			if escaped {
				switch ch {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"', '\\', '$', '`':
					b.WriteByte(ch)
				default:
					b.WriteByte('\\')
					b.WriteByte(ch)
				}
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				return b.String(), nil
			}
			b.WriteByte(ch)
		}
		return "", fmt.Errorf("unterminated double-quoted value")
	}

	// Unquoted value: strip inline comment preceded by whitespace.
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimRight(raw[:i], " \t"), nil
		}
	}
	return strings.TrimRight(raw, " \t"), nil
}

// formatEnvValue encodes val so dotenv parsers and POSIX shells (`. .env`) read it literally.
func formatEnvValue(val string) string {
	if val == "" {
		return ""
	}
	if shellSafeValue.MatchString(val) {
		return val
	}
	if !strings.ContainsAny(val, "'\r\n") {
		return "'" + val + "'"
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
			b.WriteByte(val[i])
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(val[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
