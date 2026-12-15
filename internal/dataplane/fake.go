// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"net/netip"
	"sync"
)

type usageKey struct {
	ip netip.Addr
	r  PortRange
}

// Fake is an in-memory Dataplane for tests: it records the last applied State
// and returns configurable usage numbers.
type Fake struct {
	mu         sync.Mutex
	last       State
	applied    bool
	applyCount int
	usage      map[usageKey]int
	ApplyErr   error // returned from Apply when non-nil
	UsageErr   error // returned from Usage when non-nil
	cleanups   int
	// recorded ConntrackCleaner calls and settable counters
	Leaked      []netip.Addr
	EgressFlush []netip.Addr
	StaleFlush  []netip.Addr
	// StaleProbe, if set, is called with the stale predicate of every FlushStale
	StaleProbe func(eip netip.Addr, stale func(src, dst netip.Addr) bool)
	counters   map[string]uint64
}

// FlushLeaked records the call.
func (f *Fake) FlushLeaked(_ context.Context, pod netip.Addr, _ func(netip.Addr) bool, _ func(netip.Addr) bool) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Leaked = append(f.Leaked, pod)
	return 0, nil
}

// FlushEgress records the call.
func (f *Fake) FlushEgress(_ context.Context, pod netip.Addr, _ []netip.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.EgressFlush = append(f.EgressFlush, pod)
	return 0, nil
}

// FlushStale records the call.
func (f *Fake) FlushStale(_ context.Context, eip netip.Addr, stale func(src, dst netip.Addr) bool) (int, error) {
	f.mu.Lock()
	f.StaleFlush = append(f.StaleFlush, eip)
	probe := f.StaleProbe
	f.mu.Unlock()
	if probe != nil {
		probe(eip, stale)
	}
	return 0, nil
}

// SetCounter sets a named counter.
func (f *Fake) SetCounter(name string, v uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counters == nil {
		f.counters = map[string]uint64{}
	}
	f.counters[name] = v
}

// Counters returns the counters set with SetCounter.
func (f *Fake) Counters(context.Context) (map[string]uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := map[string]uint64{}
	for k, v := range f.counters {
		m[k] = v
	}
	return m, nil
}

// NewFake returns an empty Fake.
func NewFake() *Fake { return &Fake{usage: map[usageKey]int{}} }

// Apply records the (normalized) state.
func (f *Fake) Apply(_ context.Context, s State) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ApplyErr != nil {
		return f.ApplyErr
	}
	f.last = Normalize(s)
	f.applied = true
	f.applyCount++
	return nil
}

// Usage returns the usage previously set with SetUsage (default 0).
func (f *Fake) Usage(_ context.Context, ip netip.Addr, r PortRange) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.UsageErr != nil {
		return 0, f.UsageErr
	}
	return f.usage[usageKey{ip, r}], nil
}

// SetUsage sets the number of live mappings reported for (ip, r).
func (f *Fake) SetUsage(ip netip.Addr, r PortRange, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.usage[usageKey{ip, r}] = n
}

// Cleanup counts calls and resets the recorded state.
func (f *Fake) Cleanup(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanups++
	f.last, f.applied = State{}, false
	return nil
}

// Last returns the last applied State and whether Apply was ever called.
func (f *Fake) Last() (State, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last, f.applied
}

// ApplyCount is the number of successful Apply calls.
func (f *Fake) ApplyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applyCount
}

// CleanupCount is the number of Cleanup calls.
func (f *Fake) CleanupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cleanups
}
