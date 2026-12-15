// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package cnichain installs the berth CNI chain plugin on a node: it copies
// the plugin binary into the CNI bin directory and (auto mode) appends the
// plugin to the plugins list of the active CNI network configuration,
// re-asserting it when the CNI rewrites its file. See docs/cni-chaining.md.
package cnichain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// PluginType is the plugin's "type" (= binary name in the CNI bin dir).
const PluginType = "berth"

// ErrNotConflist is returned for a single-plugin .conf file: chaining needs a
// plugins list, and converting the file would fight the CNI that owns it.
var ErrNotConflist = errors.New("not a network configuration list (no \"plugins\" array); berth can only be chained into a .conflist")

// ActiveFile returns the file a CNI runtime (libcni ConfFiles + sort, as used
// by containerd and CRI-O) loads from a directory listing: the
// lexicographically first name with extension .conf, .conflist or .json.
func ActiveFile(names []string) string {
	var c []string
	for _, n := range names {
		if strings.HasPrefix(n, ".") {
			continue
		}
		switch {
		case strings.HasSuffix(n, ".conf"), strings.HasSuffix(n, ".conflist"), strings.HasSuffix(n, ".json"):
			c = append(c, n)
		}
	}
	if len(c) == 0 {
		return ""
	}
	sort.Strings(c)
	return c[0]
}

// object is a JSON object with its key order preserved.
type object struct {
	keys []string
	vals map[string]json.RawMessage
}

func parseObject(data []byte) (object, error) {
	o := object{vals: map[string]json.RawMessage{}}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return o, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return o, fmt.Errorf("not a JSON object")
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return o, err
		}
		k, _ := kt.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return o, err
		}
		if _, dup := o.vals[k]; !dup {
			o.keys = append(o.keys, k)
		}
		o.vals[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return o, err
	}
	if dec.More() {
		return o, fmt.Errorf("trailing data")
	}
	return o, nil
}

func (o object) marshal() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(o.vals[k])
	}
	b.WriteByte('}')
	var out bytes.Buffer
	if err := json.Indent(&out, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func pluginType(raw json.RawMessage) string {
	var p struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(raw, &p)
	return p.Type
}

func compact(raw []byte) string {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return string(raw)
	}
	return b.String()
}

// plugins returns the plugins list of a conflist.
func plugins(o object) ([]json.RawMessage, error) {
	raw, ok := o.vals["plugins"]
	if !ok {
		return nil, ErrNotConflist
	}
	var ps []json.RawMessage
	if err := json.Unmarshal(raw, &ps); err != nil {
		return nil, fmt.Errorf("plugins: %w", err)
	}
	return ps, nil
}

// Patch makes entry the last element of the conflist's plugins list (any
// other berth entries are removed). changed is false when the file
// already is in that state; then out is the input unchanged. Everything
// else in the file is kept, including the order of keys.
func Patch(data []byte, entry map[string]any) (out []byte, changed bool, err error) {
	o, err := parseObject(data)
	if err != nil {
		return nil, false, err
	}
	ps, err := plugins(o)
	if err != nil {
		return nil, false, err
	}
	if entry["type"] != PluginType {
		return nil, false, fmt.Errorf("entry type must be %q", PluginType)
	}
	eb, err := json.Marshal(entry)
	if err != nil {
		return nil, false, err
	}
	want := slices.DeleteFunc(slices.Clone(ps), func(p json.RawMessage) bool { return pluginType(p) == PluginType })
	if len(want) == 0 {
		return nil, false, fmt.Errorf("the conflist has no plugin to chain after")
	}
	want = append(want, eb)
	if len(want) == len(ps) && compact(ps[len(ps)-1]) == compact(eb) {
		same := true
		for i := range want {
			if compact(want[i]) != compact(ps[i]) {
				same = false
			}
		}
		if same {
			return data, false, nil
		}
	}
	nb, err := json.Marshal(want)
	if err != nil {
		return nil, false, err
	}
	o.vals["plugins"] = nb
	out, err = o.marshal()
	return out, err == nil, err
}

// Unpatch removes every berth entry from the conflist's plugins list.
func Unpatch(data []byte) (out []byte, changed bool, err error) {
	o, err := parseObject(data)
	if err != nil {
		return nil, false, err
	}
	ps, err := plugins(o)
	if err != nil {
		return data, false, nil // a .conf never contains our entry
	}
	keep := slices.DeleteFunc(slices.Clone(ps), func(p json.RawMessage) bool { return pluginType(p) == PluginType })
	if len(keep) == len(ps) {
		return data, false, nil
	}
	nb, err := json.Marshal(keep)
	if err != nil {
		return nil, false, err
	}
	o.vals["plugins"] = nb
	out, err = o.marshal()
	return out, err == nil, err
}

// HasEntry reports whether the conflist's last plugin is berth.
func HasEntry(data []byte) bool {
	o, err := parseObject(data)
	if err != nil {
		return false
	}
	ps, err := plugins(o)
	return err == nil && len(ps) > 0 && pluginType(ps[len(ps)-1]) == PluginType
}
