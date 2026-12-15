// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package cnichain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/go-logr/logr"
)

// ErrUnparsable: the active file is not valid JSON, typically because a CNI is
// writing it in place right now (Calico's install-cni truncates and writes).
var ErrUnparsable = errors.New("unparsable CNI configuration")

// Modes of --cni-chain.
const (
	ModeOff    = "off"    // nothing is installed
	ModeNative = "native" // binary only; the CNI's own configuration declares the plugin
	ModeAuto   = "auto"   // binary + conflist patching, re-asserted on change
)

// Installer installs the plugin on this node.
type Installer struct {
	Mode      string
	ConfDir   string // host CNI config dir (mounted), e.g. /host/etc/cni/net.d
	BinDir    string // host CNI bin dir (mounted), e.g. /host/opt/cni/bin
	PluginSrc string // the plugin binary inside the agent image
	Entry     map[string]any
	Interval  time.Duration // periodic re-check (auto); default 10s
	// PollInterval is used instead of inotify when no inotify instance can
	// be had (default 1s).
	PollInterval time.Duration
	noInotify    bool // tests: behave as if no inotify instance were available
	Log          logr.Logger
	// Fight detection: re-patching the same file more than FightMax times
	// within FightWindow means another component keeps rewriting it (Cilium
	// does); patching is then suspended for FightBackoff.
	FightMax     int
	FightWindow  time.Duration
	FightBackoff time.Duration
	// OnReassert is called after the entry was (re)written into a file that
	// had changed since we last saw it: gap is the time between the
	// filesystem event (the CNI's rewrite) and our rename.
	OnReassert func(file string, gap time.Duration)
	Now        func() time.Time

	mu        sync.Mutex
	patches   []time.Time
	suspended time.Time
	lastFile  string
}

func (i *Installer) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

// InstallBinary copies PluginSrc to BinDir/berth if the content differs
// (temp file + rename: a running plugin process is never disturbed).
func (i *Installer) InstallBinary() (bool, error) {
	src, err := os.ReadFile(i.PluginSrc)
	if err != nil {
		return false, fmt.Errorf("plugin binary: %w", err)
	}
	dst := filepath.Join(i.BinDir, PluginType)
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, src) {
		return false, nil
	}
	if err := writeAtomic(dst, src, 0o755); err != nil {
		return false, fmt.Errorf("installing %s: %w", dst, err)
	}
	return true, nil
}

// writeAtomic writes data next to path under a name no CNI runtime loads
// (leading dot, .tmp) and renames it over path. The mode and ownership of an
// existing file are kept.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	uid, gid := -1, -1
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
		if s, ok := statOwner(st); ok {
			uid, gid = s[0], s[1]
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".berth-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Chown(tmp, uid, gid)
	}
	return os.Rename(tmp, path)
}

func (i *Installer) activeFile() (string, error) {
	ents, err := os.ReadDir(i.ConfDir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() || e.Type()&os.ModeSymlink != 0 {
			names = append(names, e.Name())
		}
	}
	return ActiveFile(names), nil
}

// Ensure patches the active conflist if needed. It returns the file and
// whether it was written.
func (i *Installer) Ensure() (string, bool, error) {
	name, err := i.activeFile()
	if err != nil {
		return "", false, err
	}
	if name == "" {
		return "", false, nil // no CNI config yet: nothing to chain into
	}
	path := filepath.Join(i.ConfDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		return name, false, err
	}
	out, changed, err := Patch(data, i.Entry)
	if err != nil {
		if !errors.Is(err, ErrNotConflist) {
			err = fmt.Errorf("%w: %w", ErrUnparsable, err)
		}
		return name, false, fmt.Errorf("%s: %w", name, err)
	}
	if !changed {
		return name, false, nil
	}
	i.mu.Lock()
	now := i.now()
	if now.Before(i.suspended) {
		i.mu.Unlock()
		return name, false, fmt.Errorf("%s: patching suspended until %s: another component keeps rewriting it (use --cni-chain=native and declare the plugin in the CNI's own configuration)", name, i.suspended.Format(time.RFC3339))
	}
	keep := i.patches[:0]
	for _, t := range i.patches {
		if now.Sub(t) < i.fightWindow() {
			keep = append(keep, t)
		}
	}
	i.patches = append(keep, now)
	if len(i.patches) > i.fightMax() {
		i.suspended = now.Add(i.fightBackoff())
		i.patches = nil
		i.mu.Unlock()
		return name, false, fmt.Errorf("%s was rewritten %d times within %s after berth chained into it: another component (e.g. Cilium's CNI config manager) owns it; not patching it again before %s; use --cni-chain=native",
			name, i.fightMax()+1, i.fightWindow(), i.suspended.Format(time.RFC3339))
	}
	i.mu.Unlock()
	if err := writeAtomic(path, out, 0o644); err != nil {
		return name, false, err
	}
	return name, true, nil
}

func (i *Installer) fightMax() int {
	if i.FightMax > 0 {
		return i.FightMax
	}
	return 5
}

func (i *Installer) fightWindow() time.Duration {
	if i.FightWindow > 0 {
		return i.FightWindow
	}
	return time.Minute
}

func (i *Installer) fightBackoff() time.Duration {
	if i.FightBackoff > 0 {
		return i.FightBackoff
	}
	return 5 * time.Minute
}

// Run installs the binary and, in auto mode, keeps the entry in the active
// conflist until ctx ends. It never removes anything on exit: a restarting
// agent must keep pods gated.
func (i *Installer) Run(ctx context.Context) error {
	if i.Mode == ModeOff {
		return nil
	}
	install := func() {
		if changed, err := i.InstallBinary(); err != nil {
			i.Log.Error(err, "installing the CNI plugin binary")
		} else if changed {
			i.Log.Info("installed the CNI plugin binary", "path", filepath.Join(i.BinDir, PluginType))
		}
	}
	install()
	if i.Mode == ModeNative {
		// The CNI writes the entry itself; only report whether it is there.
		t := time.NewTicker(i.interval())
		defer t.Stop()
		warned := ""
		for {
			if name, err := i.activeFile(); err == nil && name != "" {
				data, _ := os.ReadFile(filepath.Join(i.ConfDir, name))
				if !HasEntry(data) && warned != name+string(data) {
					warned = name + string(data)
					i.Log.Info("WARNING: native CNI chaining selected but the active CNI configuration does not end with the berth plugin: pods on this node are not gated", "file", name)
				}
			}
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				install()
			}
		}
	}

	if err := os.MkdirAll(i.ConfDir, 0o755); err != nil {
		i.Log.Error(err, "CNI configuration directory")
	}
	retryCh := make(chan time.Time, 1)
	var badSince time.Time
	// pending: the first filesystem event since the file was last seen
	// chained. The gap is measured from it (a CNI writing in place produces
	// several events; the unchained content may exist since the first one).
	var pending time.Time
	check := func(eventAt time.Time, why string) {
		if !eventAt.IsZero() && (pending.IsZero() || eventAt.Before(pending)) {
			pending = eventAt
		}
		name, wrote, err := i.Ensure()
		if errors.Is(err, ErrUnparsable) {
			// a CNI writing the file in place: look again shortly (its final
			// write also produces an event); only a lasting problem is an error
			if badSince.IsZero() {
				badSince = i.now()
			}
			if i.now().Sub(badSince) > 5*time.Second {
				i.Log.Error(err, "CNI chain: the active configuration stays unparsable")
				badSince = i.now()
			} else {
				i.Log.V(1).Info("CNI configuration not parsable yet (being written?), retrying", "error", err.Error())
			}
			ev := eventAt
			if ev.IsZero() {
				ev = i.now()
			}
			time.AfterFunc(100*time.Millisecond, func() {
				select {
				case retryCh <- ev:
				default:
				}
			})
			return
		}
		badSince = time.Time{}
		if err != nil {
			i.Log.Error(err, "CNI chain")
			return
		}
		since := pending
		pending = time.Time{}
		if wrote {
			gap := time.Duration(0)
			if !since.IsZero() {
				gap = i.now().Sub(since)
			}
			i.Log.Info("chained berth into the CNI configuration", "file", name, "trigger", why, "sinceChangeMs", gap.Milliseconds())
			if i.OnReassert != nil && why != "start" {
				i.OnReassert(name, gap)
			}
		}
		i.mu.Lock()
		i.lastFile = name
		i.mu.Unlock()
	}
	check(time.Time{}, "start")
	// inotify is the fast path. Its instances are a per-user kernel limit
	// (fs.inotify.max_user_instances, shared by every container of the host);
	// without one the agent polls every PollInterval and retries inotify.
	var w *fsnotify.Watcher
	var events chan fsnotify.Event
	var errs chan error
	openWatcher := func() {
		nw, err := fsnotify.NewWatcher()
		if err == nil && i.noInotify {
			nw.Close()
			nw, err = nil, errors.New("too many open files (test)")
		}
		if err == nil {
			if err = nw.Add(i.ConfDir); err != nil {
				nw.Close()
			}
		}
		if err != nil {
			i.Log.Info("WARNING: cannot watch the CNI configuration directory with inotify; polling instead (a CNI rewrite is re-asserted within the poll interval)",
				"error", err.Error(), "poll", i.pollInterval().String())
			return
		}
		w, events, errs = nw, nw.Events, nw.Errors
		i.Log.Info("watching the CNI configuration directory", "dir", i.ConfDir)
	}
	openWatcher()
	defer func() {
		if w != nil {
			w.Close()
		}
	}()
	t := time.NewTicker(i.interval())
	defer t.Stop()
	poll := time.NewTicker(i.pollInterval())
	defer poll.Stop()
	retry := time.NewTicker(30 * time.Second)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-events:
			if !ok {
				w, events, errs = nil, nil, nil
				continue
			}
			if strings.HasPrefix(filepath.Base(ev.Name), ".") {
				continue // our own temp files (and other hidden files)
			}
			check(i.now(), "fs "+ev.Op.String())
		case err := <-errs:
			i.Log.Error(err, "watching the CNI configuration directory")
		case ev := <-retryCh:
			check(ev, "retry")
		case <-poll.C:
			if w == nil {
				check(i.now(), "poll")
			}
		case <-retry.C:
			if w == nil {
				openWatcher()
			}
		case <-t.C:
			install()
			check(time.Time{}, "periodic")
		}
	}
}

func (i *Installer) pollInterval() time.Duration {
	if i.PollInterval > 0 {
		return i.PollInterval
	}
	return time.Second
}

func (i *Installer) interval() time.Duration {
	if i.Interval > 0 {
		return i.Interval
	}
	return 10 * time.Second
}

// Cleanup removes the berth entry from every conflist in confDir and then
// the plugin binary from binDir, unless a configuration still references it
// (native mode: the CNI's own configuration must be changed first).
func Cleanup(confDir, binDir string, out io.Writer) error {
	ents, err := os.ReadDir(confDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var errs []error
	referenced := false
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, ".") || !(strings.HasSuffix(n, ".conflist") || strings.HasSuffix(n, ".conf") || strings.HasSuffix(n, ".json")) {
			continue
		}
		p := filepath.Join(confDir, n)
		data, err := os.ReadFile(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		nd, changed, err := Unpatch(data)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
			continue
		}
		if changed {
			if err := writeAtomic(p, nd, 0o644); err != nil {
				errs = append(errs, err)
				continue
			}
			fmt.Fprintf(out, "removed the berth plugin from %s\n", p)
		}
		if bytes.Contains(nd, []byte(`"`+PluginType+`"`)) {
			referenced = true
		}
	}
	if binDir != "" && !referenced && len(errs) == 0 {
		b := filepath.Join(binDir, PluginType)
		if err := os.Remove(b); err == nil {
			fmt.Fprintf(out, "removed %s\n", b)
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
