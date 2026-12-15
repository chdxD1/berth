// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package cnichain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

var entry = map[string]any{"type": "berth", "socket": "/run/berth/cni.sock", "timeout": "10s", "failurePolicy": "Fail"}

const kindnet = `{
	"cniVersion": "0.3.1",
	"name": "kindnet",
	"plugins": [
	{
		"type": "ptp",
		"ipMasq": false,
		"ipam": {"type": "host-local", "dataDir": "/run/cni-ipam-state", "ranges": [[{"subnet": "10.244.1.0/24"}], [{"subnet": "fd00:10:244:1::/64"}]]},
		"mtu": 1500
	},
	{
		"type": "portmap",
		"capabilities": {"portMappings": true}
	}
	]
}
`

func types(t *testing.T, data []byte) string {
	t.Helper()
	var c struct {
		Plugins []struct {
			Type string `json:"type"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	var s []string
	for _, p := range c.Plugins {
		s = append(s, p.Type)
	}
	return strings.Join(s, ",")
}

func TestPatchIdempotentAndKeepsEverythingElse(t *testing.T) {
	out, changed, err := Patch([]byte(kindnet), entry)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if types(t, out) != "ptp,portmap,berth" {
		t.Fatal(types(t, out))
	}
	// key order kept, other plugins byte-identical after compaction
	if strings.Index(string(out), `"cniVersion"`) > strings.Index(string(out), `"name"`) ||
		strings.Index(string(out), `"name"`) > strings.Index(string(out), `"plugins"`) {
		t.Fatalf("key order:\n%s", out)
	}
	var a, b struct{ Plugins []json.RawMessage }
	_ = json.Unmarshal([]byte(kindnet), &a)
	_ = json.Unmarshal(out, &b)
	for i := range a.Plugins {
		if compact(a.Plugins[i]) != compact(b.Plugins[i]) {
			t.Fatalf("plugin %d changed", i)
		}
	}
	out2, changed, err := Patch(out, entry)
	if err != nil || changed || !bytes.Equal(out2, out) {
		t.Fatalf("second patch must be a no-op: %v %v", changed, err)
	}
	if !HasEntry(out) || HasEntry([]byte(kindnet)) {
		t.Fatal("HasEntry")
	}
}

func TestPatchForeignEdits(t *testing.T) {
	out, _, _ := Patch([]byte(kindnet), entry)
	// the CNI appended a plugin after ours: ours moves back to the end
	var c map[string]any
	_ = json.Unmarshal(out, &c)
	c["plugins"] = append(c["plugins"].([]any), map[string]any{"type": "bandwidth"})
	edited, _ := json.Marshal(c)
	out2, changed, err := Patch(edited, entry)
	if err != nil || !changed || types(t, out2) != "ptp,portmap,bandwidth,berth" {
		t.Fatalf("%v %v %s", changed, err, types(t, out2))
	}
	// a stale entry (other settings) is replaced, duplicates removed
	_ = json.Unmarshal(out, &c)
	ps := c["plugins"].([]any)
	ps[2] = map[string]any{"type": "berth", "timeout": "1s"}
	c["plugins"] = append([]any{map[string]any{"type": "berth"}}, ps...)
	edited, _ = json.Marshal(c)
	out3, changed, err := Patch(edited, entry)
	if err != nil || !changed || types(t, out3) != "ptp,portmap,berth" || !strings.Contains(string(out3), `"timeout": "10s"`) {
		t.Fatalf("%v %v %s", changed, err, out3)
	}
	// the CNI rewrote its file from scratch: the entry is added again
	out4, changed, _ := Patch([]byte(kindnet), entry)
	if !changed || !bytes.Equal(out4, out) {
		t.Fatal("rewrite")
	}
}

func TestPatchRefusesConfAndGarbage(t *testing.T) {
	if _, _, err := Patch([]byte(`{"cniVersion":"0.3.1","name":"x","type":"bridge"}`), entry); !errors.Is(err, ErrNotConflist) {
		t.Fatalf("plain .conf: %v", err)
	}
	if _, _, err := Patch([]byte(`{"plugins": [`), entry); err == nil {
		t.Fatal("garbage")
	}
	if _, _, err := Patch([]byte(`{"name":"x","plugins":[]}`), entry); err == nil {
		t.Fatal("nothing to chain after")
	}
	if _, _, err := Patch([]byte(kindnet), map[string]any{"type": "other"}); err == nil {
		t.Fatal("wrong entry type")
	}
}

func TestUnpatch(t *testing.T) {
	out, _, _ := Patch([]byte(kindnet), entry)
	back, changed, err := Unpatch(out)
	if err != nil || !changed || types(t, back) != "ptp,portmap" {
		t.Fatal(changed, err)
	}
	same, changed, _ := Unpatch([]byte(kindnet))
	if changed || string(same) != kindnet {
		t.Fatal("no entry: unchanged")
	}
	if _, changed, err := Unpatch([]byte(`{"type":"bridge"}`)); changed || err != nil {
		t.Fatal(".conf")
	}
}

func TestActiveFile(t *testing.T) {
	if f := ActiveFile([]string{"10-kindnet.conflist", "05-cilium.conflist", ".berth-1.tmp", "README", "99-x.json", "10-calico.conflist.cilium_bak"}); f != "05-cilium.conflist" {
		t.Fatal(f)
	}
	if f := ActiveFile([]string{"10-a.conflist", "10-a.conf"}); f != "10-a.conf" {
		t.Fatal(f)
	}
	if ActiveFile(nil) != "" {
		t.Fatal("empty")
	}
}

func newInstaller(t *testing.T) (*Installer, string, string) {
	conf, bin := t.TempDir(), t.TempDir()
	src := filepath.Join(t.TempDir(), "berth-cni")
	if err := os.WriteFile(src, []byte("#!plugin v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Installer{Mode: ModeAuto, ConfDir: conf, BinDir: bin, PluginSrc: src, Entry: entry, Log: logr.Discard()}, conf, bin
}

func TestEnsureAndFightDetection(t *testing.T) {
	i, conf, _ := newInstaller(t)
	if name, wrote, err := i.Ensure(); name != "" || wrote || err != nil {
		t.Fatal("empty dir: nothing to do")
	}
	p := filepath.Join(conf, "10-kindnet.conflist")
	if err := os.WriteFile(p, []byte(kindnet), 0o600); err != nil {
		t.Fatal(err)
	}
	name, wrote, err := i.Ensure()
	if name != "10-kindnet.conflist" || !wrote || err != nil {
		t.Fatal(name, wrote, err)
	}
	st, _ := os.Stat(p)
	data, _ := os.ReadFile(p)
	if st.Mode().Perm() != 0o600 || types(t, data) != "ptp,portmap,berth" {
		t.Fatalf("mode %v, %s", st.Mode(), data)
	}
	if left, _ := filepath.Glob(filepath.Join(conf, ".berth-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	if _, wrote, _ := i.Ensure(); wrote {
		t.Fatal("idempotent")
	}
	// a component that rewrites the file every time: suspended after FightMax
	clk := time.Now()
	i.Now = func() time.Time { return clk }
	i.FightMax = 3
	var lastErr error
	writes := 0
	for k := 0; k < 6; k++ {
		_ = os.WriteFile(p, []byte(kindnet), 0o600)
		clk = clk.Add(time.Second)
		if _, w, err := i.Ensure(); w {
			writes++
		} else if err != nil {
			lastErr = err
		}
	}
	if writes != 2 || lastErr == nil || !strings.Contains(lastErr.Error(), "native") {
		t.Fatalf("writes=%d err=%v", writes, lastErr)
	}
	clk = clk.Add(10 * time.Minute)
	if _, w, err := i.Ensure(); !w || err != nil {
		t.Fatal("must retry after the backoff", w, err)
	}
	// a plain .conf as the active file is refused, not converted
	_ = os.WriteFile(filepath.Join(conf, "01-bridge.conf"), []byte(`{"cniVersion":"0.3.1","name":"b","type":"bridge"}`), 0o644)
	if _, _, err := i.Ensure(); !errors.Is(err, ErrNotConflist) {
		t.Fatal(err)
	}
}

func TestInstallBinaryAndCleanup(t *testing.T) {
	i, conf, bin := newInstaller(t)
	if c, err := i.InstallBinary(); !c || err != nil {
		t.Fatal(c, err)
	}
	if c, _ := i.InstallBinary(); c {
		t.Fatal("same content: no rewrite")
	}
	st, _ := os.Stat(filepath.Join(bin, "berth"))
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatal("not executable")
	}
	p := filepath.Join(conf, "10-kindnet.conflist")
	_ = os.WriteFile(p, []byte(kindnet), 0o644)
	_, _, _ = i.Ensure()
	var out bytes.Buffer
	if err := Cleanup(conf, bin, &out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if types(t, data) != "ptp,portmap" {
		t.Fatal(string(data))
	}
	if _, err := os.Stat(filepath.Join(bin, "berth")); !os.IsNotExist(err) {
		t.Fatal("binary not removed")
	}
	// native: a .conflist the CNI owns still references the plugin -> keep the binary
	_, _ = i.InstallBinary()
	_ = os.WriteFile(filepath.Join(conf, "05-cilium.conflist.cilium_bak"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(conf, "00-native.conf"), []byte(`{"cniVersion":"1.0.0","name":"n","type":"berth"}`), 0o644)
	out.Reset()
	if err := Cleanup(conf, bin, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(bin, "berth")); err != nil {
		t.Fatal("binary removed although still referenced")
	}
	if err := Cleanup(filepath.Join(conf, "missing"), bin, &out); err != nil {
		t.Fatal("missing dir is fine")
	}
}

func TestRunAutoReasserts(t *testing.T) {
	i, conf, _ := newInstaller(t)
	p := filepath.Join(conf, "10-kindnet.conflist")
	_ = os.WriteFile(p, []byte(kindnet), 0o644)
	gaps := make(chan time.Duration, 10)
	i.OnReassert = func(_ string, g time.Duration) { gaps <- g }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = i.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(p)
		if HasEntry(data) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not chained at start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// the CNI rewrites its file (restart)
	_ = os.WriteFile(p, []byte(kindnet), 0o644)
	select {
	case g := <-gaps:
		data, _ := os.ReadFile(p)
		if !HasEntry(data) || g > 2*time.Second {
			t.Fatalf("gap %v, %s", g, data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not re-asserted")
	}
}

// Without an inotify instance (fs.inotify.max_user_instances reached) the
// installer must keep working by polling, not fail the agent.
func TestRunWithoutInotifyPolls(t *testing.T) {
	i, conf, _ := newInstaller(t)
	i.noInotify = true
	i.PollInterval = 50 * time.Millisecond
	p := filepath.Join(conf, "10-kindnet.conflist")
	_ = os.WriteFile(p, []byte(kindnet), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- i.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	rewritten := false
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(p)
		if HasEntry(data) {
			if rewritten {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				return
			}
			_ = os.WriteFile(p, []byte(kindnet), 0o644) // the CNI rewrites its file
			rewritten = true
		}
		select {
		case err := <-done:
			t.Fatalf("Run returned early: %v", err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not re-asserted by polling")
}

// A CNI that writes its file in place (truncate + write): the watcher sees
// an empty or partial file first; that is retried, not an error.
func TestRunRetriesPartiallyWrittenFile(t *testing.T) {
	i, conf, _ := newInstaller(t)
	p := filepath.Join(conf, "10-calico.conflist")
	_ = os.WriteFile(p, []byte(kindnet), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = i.Run(ctx) }()
	waitEntry := func() bool {
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if data, _ := os.ReadFile(p); HasEntry(data) {
				return true
			}
		}
		return false
	}
	if !waitEntry() {
		t.Fatal("not chained")
	}
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0o644) // truncated: empty file
	time.Sleep(30 * time.Millisecond)
	_, _ = f.Write([]byte(kindnet[:40])) // partial
	time.Sleep(30 * time.Millisecond)
	_, _ = f.Write([]byte(kindnet[40:]))
	f.Close()
	if !waitEntry() {
		t.Fatal("not re-asserted after an in-place rewrite")
	}
	if _, _, err := Patch([]byte(""), entry); err == nil {
		t.Fatal("empty must not parse")
	}
	i.ConfDir = conf
	_ = os.WriteFile(p, []byte("{"), 0o644)
	if _, _, err := i.Ensure(); !errors.Is(err, ErrUnparsable) {
		t.Fatalf("want ErrUnparsable, got %v", err)
	}
}
