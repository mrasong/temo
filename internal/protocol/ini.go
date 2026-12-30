package protocol

import (
	"fmt"
	"strings"
)

// ParseINI parses a minimal INI document (top-level keys, [section] headers,
// # or ; comments, optional single/double quotes) into a map suitable for Viper MergeConfigMap.
func ParseINI(content string) (map[string]any, error) {
	root := make(map[string]any)
	section := ""

	for lineNo, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: unclosed section header %q", lineNo+1, line)
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section == "" {
				return nil, fmt.Errorf("line %d: empty section name", lineNo+1)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", lineNo+1, line)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			return nil, fmt.Errorf("line %d: empty key", lineNo+1)
		}
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}

		if section == "" {
			root[k] = v
			continue
		}

		// Support nested headers such as [profiles.cf].
		parent := root
		parts := strings.Split(section, ".")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			existing, exists := parent[part]
			if !exists {
				next := make(map[string]any)
				parent[part] = next
				parent = next
				continue
			}
			next, ok := existing.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("line %d: section %q conflicts with scalar key", lineNo+1, section)
			}
			parent = next
		}
		parent[k] = v
	}

	return root, nil
}
