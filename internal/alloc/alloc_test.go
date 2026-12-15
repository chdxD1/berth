// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package alloc

import (
	"reflect"
	"testing"
)

func TestBlocks(t *testing.T) {
	tests := []struct {
		name  string
		c     Config
		count int
		first Block
		last  Block
	}{
		{"default", Config{1024, 65535, 512}, 126, Block{1024, 1535}, Block{65024, 65535}},
		{"unaligned min", Config{1000, 65535, 512}, 126, Block{1024, 1535}, Block{65024, 65535}},
		{"max cuts last", Config{1024, 65000, 512}, 124, Block{1024, 1535}, Block{64000, 64511}},
		{"small", Config{64, 255, 64}, 3, Block{64, 127}, Block{192, 255}},
		{"4096", Config{1, 65535, 4096}, 15, Block{4096, 8191}, Block{61440, 65535}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.c.Blocks()
			if len(b) != tc.count || tc.c.Total() != tc.count {
				t.Fatalf("count=%d want %d", len(b), tc.count)
			}
			if b[0] != tc.first || b[len(b)-1] != tc.last {
				t.Fatalf("first/last = %v %v", b[0], b[len(b)-1])
			}
			if len(FindOverlaps(b)) != 0 {
				t.Fatal("overlap in enumerated blocks")
			}
			for _, x := range b {
				if err := tc.c.CheckBlock(x.Start, x.End); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, c := range []Config{{0, 100, 64}, {10, 5, 64}, {1, 65536, 64}, {1, 100, 100}, {1, 100, 32}, {1, 100, 8192}} {
		if c.Validate() == nil || c.Blocks() != nil {
			t.Errorf("%+v should be invalid", c)
		}
	}
}

func TestCheckBlock(t *testing.T) {
	c := Config{1024, 65535, 512}
	tests := []struct {
		s, e int
		ok   bool
	}{
		{1024, 1535, true},
		{1025, 1536, false},
		{1024, 1534, false},
		{512, 1023, false},
		{65024, 65535, true},
		{65536, 66047, false},
	}
	for _, tc := range tests {
		if got := c.CheckBlock(tc.s, tc.e) == nil; got != tc.ok {
			t.Errorf("CheckBlock(%d,%d)=%v want %v", tc.s, tc.e, got, tc.ok)
		}
	}
}

func TestBlockName(t *testing.T) {
	if got := BlockName("web", 6, 1024); got != "web-v6-1024" {
		t.Fatal(got)
	}
	if got := BlockName("web", 4, 65024); got != "web-v4-65024" {
		t.Fatal(got)
	}
}

func TestCandidates(t *testing.T) {
	bl := Config{1024, 65535, 512}.Blocks()
	a := Candidates(bl, "node-a")
	if len(a) != len(bl) {
		t.Fatal("length")
	}
	if !reflect.DeepEqual(a, Candidates(bl, "node-a")) {
		t.Fatal("not deterministic")
	}
	// rotation preserves cyclic order
	idx := -1
	for i, b := range bl {
		if b == a[0] {
			idx = i
		}
	}
	for i := range a {
		if a[i] != bl[(idx+i)%len(bl)] {
			t.Fatal("not a rotation")
		}
	}
	// different nodes should not all start at the same place
	starts := map[int]bool{}
	for _, n := range []string{"n1", "n2", "n3", "n4", "n5", "n6", "kind-worker", "kind-worker2"} {
		starts[Candidates(bl, n)[0].Start] = true
	}
	if len(starts) < 4 {
		t.Fatalf("poor spread: %d distinct starts", len(starts))
	}
	if Candidates(nil, "x") != nil {
		t.Fatal("empty")
	}
}

func TestOverlaps(t *testing.T) {
	if !(Block{10, 20}).Overlaps(Block{20, 30}) || (Block{10, 19}).Overlaps(Block{20, 30}) {
		t.Fatal("Overlaps")
	}
	bl := []Block{{0, 9}, {10, 19}, {15, 25}}
	got := FindOverlaps(bl)
	if !reflect.DeepEqual(got, [][2]int{{1, 2}}) {
		t.Fatal(got)
	}
	if !OverlapsAny(Block{5, 6}, bl) || OverlapsAny(Block{30, 40}, bl) {
		t.Fatal("OverlapsAny")
	}
}
