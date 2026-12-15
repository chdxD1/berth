// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Minute)
	recent := now.Add(-10 * time.Second)
	base := DecideInput{BlockSize: 512, UsageKnown: true, Now: now, GrowThreshold: 0.7, ShrinkThreshold: 0.3, DrainGrace: time.Minute}
	act := func(start, usage int) BlockInfo { return BlockInfo{Start: start, Usage: usage} }
	drn := func(start, usage int, since time.Time) BlockInfo {
		return BlockInfo{Start: start, Usage: usage, Draining: true, DrainingSince: since}
	}
	tests := []struct {
		name string
		mod  func(*DecideInput)
		want Decision
	}{
		{"no pods no blocks", func(in *DecideInput) {}, Decision{Undrain: -1}},
		{"first pod claims", func(in *DecideInput) { in.HasLocalPods = true }, Decision{Claim: true, Undrain: -1}},
		{"below grow threshold", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 358)} // 358 < 358.4
		}, Decision{Undrain: -1}},
		{"at grow threshold", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 359)}
		}, Decision{Claim: true, Undrain: -1}},
		{"grow across two blocks", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 400), act(512, 400)} // 800/1024 = .78
		}, Decision{Claim: true, Undrain: -1}},
		{"grow prefers undrain", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 500), drn(512, 3, recent), drn(1024, 9, recent)}
		}, Decision{Undrain: 1024}},
		{"grow skips deletable draining", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 500), drn(512, 0, old)}
		}, Decision{Claim: true, Undrain: -1, Delete: []int{512}}},
		{"shrink least used", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 50), act(512, 10), act(1024, 40)} // others 90 < .3*1024
		}, Decision{Undrain: -1, Drain: []int{512}}},
		{"no shrink when others busy", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 300), act(512, 0)} // 300 >= 153.6
		}, Decision{Undrain: -1}},
		{"single block never drains", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 0)}
		}, Decision{Undrain: -1}},
		{"delete drained idle after grace", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 10), drn(512, 0, old)}
		}, Decision{Undrain: -1, Delete: []int{512}}},
		{"keep draining within grace", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 10), drn(512, 0, recent)}
		}, Decision{Undrain: -1}},
		{"keep draining while used", func(in *DecideInput) {
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 10), drn(512, 1, old)}
		}, Decision{Undrain: -1}},
		{"no pods drains all active", func(in *DecideInput) {
			in.Blocks = []BlockInfo{act(512, 0), act(0, 5), drn(1024, 0, old)}
		}, Decision{Undrain: -1, Drain: []int{0, 512}, Delete: []int{1024}}},
		{"no pods never claims despite load", func(in *DecideInput) {
			in.Blocks = []BlockInfo{act(0, 500)}
		}, Decision{Undrain: -1, Drain: []int{0}}},
		{"usage unknown: min claim only", func(in *DecideInput) {
			in.UsageKnown = false
			in.HasLocalPods = true
		}, Decision{Claim: true, Undrain: -1}},
		{"usage unknown: no shrink/delete/grow", func(in *DecideInput) {
			in.UsageKnown = false
			in.HasLocalPods = true
			in.Blocks = []BlockInfo{act(0, 0), act(512, 0), drn(1024, 0, old)}
		}, Decision{Undrain: -1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			tc.mod(&in)
			got := Decide(in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestSIDFor(t *testing.T) {
	p := netip.MustParsePrefix("fd5e:6e61:74::/64")
	got, ok := SIDFor(p, netip.MustParseAddr("fc00:f853:ccd:e793:0:242:ac12:3"))
	if !ok || got != netip.MustParseAddr("fd5e:6e61:74::242:ac12:3") {
		t.Fatalf("got %v %v", got, ok)
	}
	if _, ok := SIDFor(p, netip.MustParseAddr("10.0.0.1")); ok {
		t.Fatal("v4 must fail")
	}
	if _, ok := SIDFor(netip.MustParsePrefix("10.0.0.0/8"), netip.MustParseAddr("fc00::1")); ok {
		t.Fatal("v4 prefix must fail")
	}
	if _, ok := SIDFor(netip.MustParsePrefix("fd00::/96"), netip.MustParseAddr("fc00::1")); ok {
		t.Fatal("prefix longer than /64 must fail")
	}
	got, _ = SIDFor(netip.MustParsePrefix("fd5e:6e61::/32"), netip.MustParseAddr("fc00::1:2"))
	if got != netip.MustParseAddr("fd5e:6e61::1:2") {
		t.Fatal(got)
	}
}
