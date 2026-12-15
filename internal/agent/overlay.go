// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
)

// overlayTTL bounds how long a local write is remembered while waiting for the
// informer cache to catch up.
const overlayTTL = 30 * time.Second

type overlayEntry struct {
	blk     egressv1.PortBlock // desired object (create/update); name only when deleted
	deleted bool
	at      time.Time
}

// overlay remembers this agent's own recent PortBlock writes so that a sync
// running before the informer cache reflects them does not decide again on
// stale data (e.g. double-claiming a block).
type overlay struct {
	mu      sync.Mutex
	entries map[string]overlayEntry
}

func newOverlay() *overlay { return &overlay{entries: map[string]overlayEntry{}} }

func (o *overlay) created(b egressv1.PortBlock, now time.Time) { o.put(b, false, now) }
func (o *overlay) updated(b egressv1.PortBlock, now time.Time) { o.put(b, false, now) }
func (o *overlay) deleted(name string, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.entries[name] = overlayEntry{blk: egressv1.PortBlock{ObjectMeta: metav1.ObjectMeta{Name: name}}, deleted: true, at: now}
}

func (o *overlay) put(b egressv1.PortBlock, del bool, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.entries[b.Name] = overlayEntry{blk: *b.DeepCopy(), deleted: del, at: now}
}

// apply merges remembered writes into a freshly listed set and drops entries
// that the cache has caught up with, or that expired.
func (o *overlay) apply(list []egressv1.PortBlock, now time.Time) []egressv1.PortBlock {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.entries) == 0 {
		return list
	}
	idx := map[string]int{}
	for i := range list {
		idx[list[i].Name] = i
	}
	drop := map[int]bool{}
	for name, e := range o.entries {
		if now.Sub(e.at) > overlayTTL {
			delete(o.entries, name)
			continue
		}
		i, found := idx[name]
		switch {
		case e.deleted && !found:
			delete(o.entries, name) // cache caught up
		case e.deleted:
			drop[i] = true
		case !found:
			list = append(list, *e.blk.DeepCopy())
		case equality.Semantic.DeepEqual(list[i].Status, e.blk.Status) &&
			equality.Semantic.DeepEqual(list[i].Spec, e.blk.Spec):
			delete(o.entries, name) // cache caught up
		default:
			list[i].Status = *e.blk.Status.DeepCopy()
		}
	}
	if len(drop) == 0 {
		return list
	}
	out := make([]egressv1.PortBlock, 0, len(list))
	for i := range list {
		if !drop[i] {
			out = append(out, list[i])
		}
	}
	return out
}
