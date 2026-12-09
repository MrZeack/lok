package filestore

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/MrZeack/lok/internal/store"
)

type iniDriver struct{}

func (iniDriver) load(data []byte) ([]kvPair, error) {
	lines := splitLines(string(data))
	section := ""
	index := make(map[string]int)
	var pairs []kvPair

	for lineNo, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			sec, ok := parseINISection(trimmed)
			if !ok {
				return nil, fmt.Errorf("line %d: malformed INI section header", lineNo+1)
			}
			section = sec
			continue
		}

		k, v, _, ok := parseINIKV(line)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo+1)
		}
		fullKey := k
		if section != "" {
			fullKey = section + "." + k
		}
		if pos, exists := index[fullKey]; exists {
			pairs[pos].value = v
		} else {
			index[fullKey] = len(pairs)
			pairs = append(pairs, kvPair{key: fullKey, value: v})
		}
	}
	return pairs, nil
}

func (iniDriver) set(data []byte, key, value string) ([]byte, error) {
	targetSec, targetKey := splitINIKey(key)
	encoded := formatINIValue(value)

	if len(data) == 0 {
		if targetSec == "" {
			return []byte(targetKey + " = " + encoded + "\n"), nil
		}
		return []byte("[" + targetSec + "]\n" + targetKey + " = " + encoded + "\n"), nil
	}

	lines := splitLines(string(data))
	section := ""
	sectionFound := targetSec == ""
	insertAt := -1
	replaced := false

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			sec, ok := parseINISection(trimmed)
			if !ok {
				continue
			}
			if section == targetSec && !replaced {
				insertAt = i
			}
			section = sec
			if section == targetSec {
				sectionFound = true
			}
			continue
		}
		k, _, delim, ok := parseINIKV(line)
		if !ok {
			continue
		}
		if section == targetSec && k == targetKey {
			leadLen := len(line) - len(strings.TrimLeftFunc(line, unicode.IsSpace))
			lines[i] = line[:leadLen] + targetKey + delim + encoded
			replaced = true
		}
	}

	if !replaced {
		newLine := targetKey + " = " + encoded
		switch {
		case sectionFound && insertAt >= 0:
			// Insert right before the next section header (above any trailing blank line).
			pos := insertAt
			for pos > 0 && strings.TrimSpace(lines[pos-1]) == "" {
				pos--
			}
			lines = append(lines[:pos], append([]string{newLine}, lines[pos:]...)...)
		case sectionFound:
			lines = append(lines, newLine)
		default:
			if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
				lines = append(lines, "")
			}
			lines = append(lines, "["+targetSec+"]", newLine)
		}
	}

	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

func (iniDriver) del(data []byte, key string) ([]byte, error) {
	targetSec, targetKey := splitINIKey(key)
	lines := splitLines(string(data))
	kept := make([]string, 0, len(lines))
	section := ""
	found := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if sec, ok := parseINISection(trimmed); ok {
				section = sec
			}
			kept = append(kept, line)
			continue
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if k, _, _, ok := parseINIKV(line); ok && section == targetSec && k == targetKey {
				found = true
				continue
			}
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

func splitINIKey(key string) (section, field string) {
	if dot := strings.IndexByte(key, '.'); dot >= 0 {
		return key[:dot], key[dot+1:]
	}
	return "", key
}

func parseINISection(trimmed string) (string, bool) {
	end := strings.IndexByte(trimmed, ']')
	if end <= 1 {
		return "", false
	}
	sec := strings.TrimSpace(trimmed[1:end])
	if sec == "" {
		return "", false
	}
	return sec, true
}

func parseINIKV(line string) (key, value, delim string, ok bool) {
	sepIdx := strings.IndexAny(line, "=:")
	if sepIdx <= 0 {
		return "", "", "", false
	}
	key = strings.TrimSpace(line[:sepIdx])
	if key == "" {
		return "", "", "", false
	}
	sepChar := string(line[sepIdx])
	delim = " " + sepChar + " "

	rawVal := strings.TrimSpace(line[sepIdx+1:])
	if len(rawVal) >= 2 && ((rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"') || (rawVal[0] == '\'' && rawVal[len(rawVal)-1] == '\'')) {
		if rawVal[0] == '"' {
			val, err := parseEnvValue(rawVal)
			if err == nil {
				return key, val, delim, true
			}
		}
		return key, rawVal[1 : len(rawVal)-1], delim, true
	}
	return key, rawVal, delim, true
}

func formatINIValue(val string) string {
	if val == "" {
		return ""
	}
	if strings.ContainsAny(val, "\r\n#;\"") || strings.HasPrefix(val, " ") || strings.HasSuffix(val, " ") {
		return formatEnvValue(val)
	}
	return val
}
