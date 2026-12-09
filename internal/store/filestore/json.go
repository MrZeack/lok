package filestore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/MrZeack/lok/internal/store"
)

type jsonDriver struct{}

func (jsonDriver) load(data []byte) ([]kvPair, error) {
	root, err := decodeJSONMap(data)
	if err != nil {
		return nil, err
	}
	var pairs []kvPair
	flattenJSON("", root, &pairs)
	return pairs, nil
}

func (jsonDriver) set(data []byte, key, value string) ([]byte, error) {
	root, err := decodeJSONMap(data)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(key, ".")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next, exists := cur[seg]
		if !exists {
			child := make(map[string]any)
			cur[seg] = child
			cur = child
			continue
		}
		childMap, ok := next.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("key segment %q is not a JSON object", strings.Join(parts[:i+1], "."))
		}
		cur = childMap
	}
	cur[parts[len(parts)-1]] = value

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode json: %w", err)
	}
	return append(out, '\n'), nil
}

func (jsonDriver) del(data []byte, key string) ([]byte, error) {
	root, err := decodeJSONMap(data)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(key, ".")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		next, exists := cur[parts[i]]
		if !exists {
			return nil, store.ErrNotFound
		}
		childMap, ok := next.(map[string]any)
		if !ok {
			return nil, store.ErrNotFound
		}
		cur = childMap
	}
	leaf := parts[len(parts)-1]
	if _, exists := cur[leaf]; !exists {
		return nil, store.ErrNotFound
	}
	delete(cur, leaf)

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode json: %w", err)
	}
	return append(out, '\n'), nil
}

func decodeJSONMap(data []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return make(map[string]any), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("invalid JSON object: %w", err)
	}
	if root == nil {
		root = make(map[string]any)
	}
	return root, nil
}

func flattenJSON(prefix string, m map[string]any, out *[]kvPair) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		switch v := m[k].(type) {
		case map[string]any:
			flattenJSON(full, v, out)
		case string:
			*out = append(*out, kvPair{key: full, value: v})
		case json.Number:
			*out = append(*out, kvPair{key: full, value: v.String()})
		case bool:
			*out = append(*out, kvPair{key: full, value: strconv.FormatBool(v)})
		}
	}
}
