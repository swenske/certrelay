package engine

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"go.yaml.in/yaml/v4"

	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
)

// ConfigText returns the configuration file as it is on disk.
func (e *Engine) ConfigText() ([]byte, error) { return os.ReadFile(e.cfgPath) }

// SaveConfig validates data, keeps a dated copy of the previous file, writes
// data and starts using it.
func (e *Engine) SaveConfig(data []byte, actor string) error {
	cfg, err := config.Parse(data)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(e.cfgPath)
	if err != nil {
		return err
	}
	if bytes.Equal(old, data) {
		return nil
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(e.cfgPath); err == nil {
		mode = st.Mode().Perm()
	}
	backup := e.cfgPath + ".bak-" + time.Now().UTC().Format("20060102T150405Z")
	if err := store.WriteFile(backup, old, mode); err != nil {
		return fmt.Errorf("back up the configuration: %w", err)
	}
	pruneConfigBackups(e.cfgPath, 10)
	if err := store.WriteFile(e.cfgPath, data, mode); err != nil {
		return fmt.Errorf("write the configuration (is its directory mounted read-write?): %w", err)
	}
	e.apply(cfg)
	e.event(store.Event{Kind: "config", OK: true, Actor: actor, Message: "configuration saved (previous one in " + filepath.Base(backup) + ")"})
	return nil
}

// ReloadConfig reads the file again (after an edit outside the UI).
func (e *Engine) ReloadConfig(actor string) error {
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		return err
	}
	e.apply(cfg)
	e.event(store.Event{Kind: "config", OK: true, Actor: actor, Message: "configuration reloaded from disk"})
	return nil
}

func pruneConfigBackups(path string, keep int) {
	m, _ := filepath.Glob(path + ".bak-2*")
	sort.Strings(m)
	for len(m) > keep {
		_ = os.Remove(m[0])
		m = m[1:]
	}
}

// PinHostKey writes a target's host_key into the configuration, keeping the
// file's comments and layout.
func (e *Engine) PinHostKey(target, line, actor string) error {
	data, err := os.ReadFile(e.cfgPath)
	if err != nil {
		return err
	}
	out, err := setTargetField(data, target, "host_key", line)
	if err != nil {
		return err
	}
	if err := e.SaveConfig(out, actor); err != nil {
		return err
	}
	e.event(store.Event{Kind: "config", Target: target, OK: true, Actor: actor, Message: "host key pinned: " + line})
	return nil
}

func setTargetField(data []byte, target, field, value string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the configuration is not a YAML mapping")
	}
	root := doc.Content[0]
	targets := mapValue(root, "targets")
	if targets == nil || targets.Kind != yaml.SequenceNode {
		return nil, errors.New("no targets list in the configuration")
	}
	for _, t := range targets.Content {
		if t.Kind != yaml.MappingNode {
			continue
		}
		if n := mapValue(t, "name"); n == nil || n.Value != target {
			continue
		}
		if v := mapValue(t, field); v != nil {
			v.Kind, v.Tag, v.Value, v.Style = yaml.ScalarNode, "!!str", value, yaml.DoubleQuotedStyle
		} else {
			t.Content = append(t.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: yaml.DoubleQuotedStyle})
		}
		// v3's layout with an indent of 2 and no line width: yaml v4's
		// NewEncoder folds long strings - a pinned host key - at 80 columns
		var buf bytes.Buffer
		enc, err := yaml.NewDumper(&buf, yaml.WithV3Defaults(), yaml.WithIndent(2), yaml.WithLineWidth(-1))
		if err != nil {
			return nil, err
		}
		if err := enc.Dump(&doc); err != nil {
			return nil, err
		}
		if err := enc.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, fmt.Errorf("no target called %q", target)
}

func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
