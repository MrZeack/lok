package filestore

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/MrZeack/lok/internal/store"
)

type yamlDriver struct{}

func (yamlDriver) load(data []byte) ([]kvPair, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	root, err := yamlRootMapping(&doc, false)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, nil
	}
	var pairs []kvPair
	flattenYAML("", root, &pairs)
	return pairs, nil
}

func (yamlDriver) set(data []byte, key, value string) ([]byte, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
	}
	root, err := yamlRootMapping(&doc, true)
	if err != nil {
		return nil, err
	}

	parts := strings.Split(key, ".")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		valNode := findYAMLKey(cur, seg)
		if valNode == nil {
			keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: seg}
			mapNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			cur.Content = append(cur.Content, keyNode, mapNode)
			cur = mapNode
			continue
		}
		if valNode.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("key segment %q is not a YAML mapping", strings.Join(parts[:i+1], "."))
		}
		cur = valNode
	}

	leaf := parts[len(parts)-1]
	if existing := findYAMLKey(cur, leaf); existing != nil {
		existing.Kind = yaml.ScalarNode
		existing.Tag = "!!str"
		existing.Value = value
		existing.Content = nil
	} else {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: leaf}
		valNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
		cur.Content = append(cur.Content, keyNode, valNode)
	}

	return encodeYAML(&doc)
}

func (yamlDriver) del(data []byte, key string) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, store.ErrNotFound
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	root, err := yamlRootMapping(&doc, false)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, store.ErrNotFound
	}

	parts := strings.Split(key, ".")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		next := findYAMLKey(cur, parts[i])
		if next == nil || next.Kind != yaml.MappingNode {
			return nil, store.ErrNotFound
		}
		cur = next
	}

	leaf := parts[len(parts)-1]
	deleted := false
	for i := 0; i+1 < len(cur.Content); i += 2 {
		if cur.Content[i].Value == leaf {
			cur.Content = append(cur.Content[:i], cur.Content[i+2:]...)
			deleted = true
			break
		}
	}
	if !deleted {
		return nil, store.ErrNotFound
	}
	return encodeYAML(&doc)
}

func yamlRootMapping(doc *yaml.Node, create bool) (*yaml.Node, error) {
	if doc.Kind == 0 || len(doc.Content) == 0 {
		if !create {
			return nil, nil
		}
		doc.Kind = yaml.DocumentNode
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc.Content = []*yaml.Node{root}
		return root, nil
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		if !create {
			return nil, nil
		}
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
		return root, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected top-level YAML mapping")
	}
	return root, nil
}

func findYAMLKey(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func flattenYAML(prefix string, mapping *yaml.Node, out *[]kvPair) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := mapping.Content[i].Value
		v := mapping.Content[i+1]
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		switch v.Kind {
		case yaml.MappingNode:
			flattenYAML(full, v, out)
		case yaml.ScalarNode:
			if v.Tag == "!!null" {
				continue
			}
			*out = append(*out, kvPair{key: full, value: v.Value})
		}
	}
}

func encodeYAML(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, fmt.Errorf("encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close yaml encoder: %w", err)
	}
	return buf.Bytes(), nil
}
