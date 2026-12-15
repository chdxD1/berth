// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package cni holds the node agent's side of the berth CNI chain plugin:
// the registry of pod sandboxes the plugin reported, the unix-socket API the
// plugin talks to, and the shared wire types.
package cni

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Registration is one pod sandbox reported by the plugin (CNI ADD).
type Registration struct {
	ContainerID string            `json:"containerID"`
	IfName      string            `json:"ifName,omitempty"`
	Namespace   string            `json:"namespace"`
	Name        string            `json:"name"`
	UID         string            `json:"uid"`
	IPs         []netip.Addr      `json:"ips,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`   // pod labels at ADD (the informer may lag)
	NSLabels    map[string]string `json:"nsLabels,omitempty"` // namespace labels at ADD
	Added       time.Time         `json:"added"`
	// Deleted is set by CNI DEL (or GC): the sandbox is gone. The entry is
	// kept as a tombstone so that the pod's IPs from a not yet updated pod
	// status are not used any more.
	Deleted *time.Time `json:"deleted,omitempty"`
}

// Active reports whether the sandbox still exists.
func (r Registration) Active() bool { return r.Deleted == nil }

// Registry keeps the registrations in memory and, when Dir is set, one JSON
// file per sandbox under Dir (/run/berth/registrations on the host: tmpfs,
// cleared on reboot together with every sandbox). A restarted agent reloads it.
type Registry struct {
	Dir string
	Now func() time.Time

	mu   sync.Mutex
	byID map[string]Registration
	seq  uint64 // bumped on every change
}

// OpenRegistry loads every registration found in dir (created if missing).
// Unreadable files are skipped and reported.
func OpenRegistry(dir string) (*Registry, []error) {
	r := &Registry{Dir: dir, byID: map[string]Registration{}}
	if dir == "" {
		return r, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return r, []error{err}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return r, []error{err}
	}
	var errs []error
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var reg Registration
		if err := json.Unmarshal(b, &reg); err != nil || reg.ContainerID == "" {
			errs = append(errs, fmt.Errorf("registration %s: invalid (%v)", e.Name(), err))
			_ = os.Remove(filepath.Join(dir, e.Name()))
			continue
		}
		r.byID[reg.ContainerID] = reg
	}
	r.seq = 1
	return r, errs
}

func (r *Registry) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func validID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return id != "." && id != ".."
}

func (r *Registry) file(id string) string { return filepath.Join(r.Dir, id+".json") }

// persist writes the registration atomically (temp file + rename).
func (r *Registry) persist(reg Registration) error {
	if r.Dir == "" {
		return nil
	}
	b, err := json.Marshal(reg)
	if err != nil {
		return err
	}
	tmp := filepath.Join(r.Dir, "."+reg.ContainerID+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.file(reg.ContainerID))
}

// Add records (or replaces) a sandbox and returns the new sequence number.
func (r *Registry) Add(reg Registration) (uint64, error) {
	if !validID(reg.ContainerID) {
		return 0, fmt.Errorf("invalid container id %q", reg.ContainerID)
	}
	if reg.Added.IsZero() {
		reg.Added = r.now()
	}
	reg.Deleted = nil
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.persist(reg); err != nil {
		return 0, err
	}
	r.byID[reg.ContainerID] = reg
	r.seq++
	return r.seq, nil
}

// Delete marks a sandbox as deleted (tombstone). Unknown ids are fine (DEL is
// idempotent). It returns the registration (if any) and the sequence number.
func (r *Registry) Delete(id string) (Registration, bool, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, ok := r.byID[id]
	if !ok || reg.Deleted != nil {
		return reg, ok, r.seq
	}
	t := r.now()
	reg.Deleted = &t
	if err := r.persist(reg); err != nil {
		// still tombstoned in memory; the file is retried by the next change
		_ = err
	}
	r.byID[id] = reg
	r.seq++
	return reg, true, r.seq
}

// Forget removes entries for which drop returns true (GC). Returns how many.
func (r *Registry) Forget(drop func(Registration) bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for id, reg := range r.byID {
		if drop(reg) {
			delete(r.byID, id)
			if r.Dir != "" {
				_ = os.Remove(r.file(id))
			}
			n++
		}
	}
	if n > 0 {
		r.seq++
	}
	return n
}

// Snapshot returns all registrations sorted by container id.
func (r *Registry) Snapshot() []Registration {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Registration, 0, len(r.byID))
	for _, reg := range r.byID {
		out = append(out, reg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ContainerID < out[j].ContainerID })
	return out
}

// Get returns one registration.
func (r *Registry) Get(id string) (Registration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, ok := r.byID[id]
	return reg, ok
}

// Seq is the current sequence number (bumped on every change).
func (r *Registry) Seq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// PodView is what the registry says about one pod (by UID).
type PodView struct {
	// Known: at least one registration (active or deleted) exists.
	Known bool
	// Active: at least one sandbox of the pod is registered and not deleted.
	Active bool
	// IPs of the active sandboxes.
	IPs []netip.Addr
	// Newest active registration (for pods the informer does not know yet).
	Latest Registration
}

// ByUID folds the registrations per pod UID.
func ByUID(regs []Registration) map[string]PodView {
	out := map[string]PodView{}
	for _, reg := range regs {
		v := out[reg.UID]
		v.Known = true
		if reg.Active() {
			v.Active = true
			v.IPs = append(v.IPs, reg.IPs...)
			if v.Latest.Added.Before(reg.Added) || v.Latest.ContainerID == "" {
				v.Latest = reg
			}
		}
		out[reg.UID] = v
	}
	return out
}

// ErrNotFound is returned for unknown pods.
var ErrNotFound = errors.New("not found")
