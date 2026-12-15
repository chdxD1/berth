// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package divert

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"

	"github.com/chdxD1/berth/internal/dataplane"
)

// The object must be part of every tested build (`make test` builds it).
func TestObjectBuilt(t *testing.T) {
	spec, err := LoadSpec()
	if errors.Is(err, ErrNoObject) {
		t.Fatalf("%v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if spec.Programs["berth_divert"] == nil {
		t.Fatalf("no program berth_divert in the object")
	}
	// the Go structs must match the C layout
	sizes := map[string][2]int{
		"cfg":    {4, binary.Size(cfgValue{})},
		"pods4":  {4, 4},
		"pods6":  {16, 4},
		"dst4":   {binary.Size(lpm4{}), 4},
		"dst6":   {binary.Size(lpm6{}), 4},
		"groups": {32, 4},
		"stats":  {4, 8},
	}
	for name, kv := range sizes {
		m := spec.Maps[name]
		if m == nil {
			t.Fatalf("map %s missing", name)
		}
		if int(m.KeySize) != kv[0] || int(m.ValueSize) != kv[1] {
			t.Errorf("map %s: key/value size %d/%d, Go side %d/%d", name, m.KeySize, m.ValueSize, kv[0], kv[1])
		}
	}
	if n := spec.Maps["stats"].MaxEntries; n != stMax {
		t.Errorf("stats has %d entries, Go side %d", n, stMax)
	}
}

func TestAssignIDs(t *testing.T) {
	a, b, c, x := hashKey("4:a"), hashKey("4:b"), hashKey("6:a"), hashKey("4:gone")
	ids := assignIDs([]groupHash{a, b, c}, map[groupHash]uint32{b: 1, x: 2})
	if ids[b] != 1 {
		t.Errorf("existing id not kept: %d", ids[b])
	}
	if ids[a] == 1 || ids[a] == 2 || ids[c] == 1 || ids[c] == 2 || ids[a] == ids[c] || ids[a] == 0 || ids[c] == 0 {
		t.Errorf("fresh ids must avoid ids still in use: %v", ids)
	}
	if _, ok := ids[x]; ok {
		t.Errorf("stale key assigned")
	}
	again := assignIDs([]groupHash{c, a, b}, map[groupHash]uint32{b: 1, x: 2})
	if again[a] != ids[a] || again[c] != ids[c] {
		t.Errorf("not deterministic: %v vs %v", ids, again)
	}
}

func mp(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func ma(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// sampleStates covers the resolution rules that matter for the divert:
// exclusions, bypass with a more specific destination, active / inactive
// egresses with every onUnavailable policy, several egresses per pod.
func sampleStates() []dataplane.State {
	blk := []dataplane.PortRange{{Start: 1024, End: 1535}}
	excl4 := mp("10.244.0.0/16", "10.96.0.0/16", "172.18.0.2/32")
	excl6 := mp("fd00:10:244::/56", "fd00:10:96::/112")
	f := func(fam int, pods []netip.Addr, active bool, dst, byp []netip.Prefix, pol dataplane.UnavailablePolicy) dataplane.FamilyState {
		fs := dataplane.FamilyState{Family: fam, LocalPodIPs: pods, Destinations: dst, BypassCIDRs: byp, OnUnavailable: pol}
		if fam == 4 {
			fs.EgressIP, fs.ExcludedCIDRs = netip.MustParseAddr("192.0.2.1"), excl4
		} else {
			fs.EgressIP, fs.ExcludedCIDRs = netip.MustParseAddr("2001:db8::1"), excl6
		}
		if active {
			fs.ActiveBlocks = blk
		}
		return fs
	}
	byp4 := mp("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
	byp6 := mp("fc00::/7", "fe80::/10")
	eg := func(name string, fs ...dataplane.FamilyState) dataplane.EgressState {
		return dataplane.EgressState{Name: name, Families: fs}
	}
	return []dataplane.State{
		{},
		{Egresses: []dataplane.EgressState{eg("e",
			f(4, ma("10.244.1.5", "10.244.1.6"), true, mp("0.0.0.0/0"), nil, dataplane.UnavailableDrop),
			f(6, ma("fd00:10:244:1::5"), true, mp("::/0"), nil, dataplane.UnavailableDrop))}},
		{Egresses: []dataplane.EgressState{eg("coil",
			f(4, ma("10.244.1.5"), true, mp("0.0.0.0/0", "10.1.0.0/24"), byp4, dataplane.UnavailableAllow),
			f(6, ma("fd00:10:244:1::5"), true, mp("::/0", "fc00:1::/64"), byp6, dataplane.UnavailableAllow))}},
		{Egresses: []dataplane.EgressState{
			eg("drop", f(4, ma("10.244.1.5"), false, mp("0.0.0.0/0"), nil, dataplane.UnavailableDrop)),
			eg("hold", f(4, ma("10.244.1.6"), false, mp("0.0.0.0/0"), nil, dataplane.UnavailableHold)),
			eg("allow", f(4, ma("10.244.1.7"), false, mp("0.0.0.0/0"), nil, dataplane.UnavailableAllow)),
		}},
		{Egresses: []dataplane.EgressState{
			eg("a", f(4, ma("10.244.1.5", "10.244.1.6"), true, mp("0.0.0.0/0"), nil, dataplane.UnavailableDrop),
				f(6, ma("fd00:10:244:1::5", "fd00:10:244:1::6"), true, mp("::/0"), byp6, dataplane.UnavailableHold)),
			eg("b", f(4, ma("10.244.1.5"), false, mp("198.51.100.0/24"), nil, dataplane.UnavailableAllow)),
			eg("c", f(4, ma("10.244.1.6"), true, mp("198.51.100.128/25", "203.0.113.7/32"), nil, dataplane.UnavailableAllow),
				f(6, ma("fd00:10:244:1::6"), false, mp("fc00:1::/48"), nil, dataplane.UnavailableDrop)),
		}},
	}
}

var (
	sampleSrcs = ma("10.244.1.5", "10.244.1.6", "10.244.1.7", "10.244.1.8", "fd00:10:244:1::5", "fd00:10:244:1::6", "fd00:10:244:1::7")
	sampleDsts = ma("0.0.0.0", "1.1.1.1", "9.255.255.255", "10.0.0.1", "10.1.0.0", "10.1.0.255", "10.1.1.0",
		"10.96.0.10", "10.244.2.3", "172.18.0.2", "172.18.0.3", "192.168.1.1", "198.51.100.1", "198.51.100.127",
		"198.51.100.128", "198.51.100.255", "203.0.113.7", "203.0.113.8", "255.255.255.255",
		"::", "2001:db8::99", "fc00:1::1", "fc00:1:0:1::1", "fc00:2::1", "fd00:10:244:2::3", "fd00:10:96::a", "fe80::1", "ffff::1")
)

// The BPF verdict computed from the map entries equals the specification
// derived from dataplane.Resolve for every sample (pod, destination) pair.
func TestEntriesMatchResolve(t *testing.T) {
	for i, s := range sampleStates() {
		s = dataplane.Normalize(s)
		m := dataplane.RenderDivert(s)
		// some ids already taken by other (stale) groups
		ids := assignIDs(groupKeys(m), map[groupHash]uint32{hashKey("4:stale"): 1, hashKey("6:stale"): 3})
		e := desiredEntries(m, ids)
		for _, src := range sampleSrcs {
			for _, dst := range sampleDsts {
				gd, gf := e.verdict(src, dst)
				wd, wf := dataplane.ResolveDivert(s, src, dst)
				if gd != wd || gf != wf {
					t.Errorf("state %d: %s -> %s: map entries give divert=%v failClosed=%v, Resolve %v/%v", i, src, dst, gd, gf, wd, wf)
				}
			}
		}
	}
}

// sim is an in-memory copy of the maps that applies syncMaps' write order
// one entry at a time, calling check after every write.
type sim struct{ e entries }

func simSync(t *testing.T, s *sim, want entries, check func(step string)) {
	t.Helper()
	upsert := func(name string, n int, f func(i int)) {
		for i := 0; i < n; i++ {
			f(i)
			check(name)
		}
	}
	// dst4, dst6, pods4, pods6 upserts; pods4, pods6, dst4, dst6 deletes
	var d4 []lpm4
	for k, v := range want.dst4 {
		if hv, ok := s.e.dst4[k]; !ok || hv != v {
			d4 = append(d4, k)
		}
	}
	upsert("dst4+", len(d4), func(i int) { s.e.dst4[d4[i]] = want.dst4[d4[i]] })
	var d6 []lpm6
	for k, v := range want.dst6 {
		if hv, ok := s.e.dst6[k]; !ok || hv != v {
			d6 = append(d6, k)
		}
	}
	upsert("dst6+", len(d6), func(i int) { s.e.dst6[d6[i]] = want.dst6[d6[i]] })
	var p4 [][4]byte
	for k, v := range want.pods4 {
		if hv, ok := s.e.pods4[k]; !ok || hv != v {
			p4 = append(p4, k)
		}
	}
	upsert("pods4+", len(p4), func(i int) { s.e.pods4[p4[i]] = want.pods4[p4[i]] })
	var p6 [][16]byte
	for k, v := range want.pods6 {
		if hv, ok := s.e.pods6[k]; !ok || hv != v {
			p6 = append(p6, k)
		}
	}
	upsert("pods6+", len(p6), func(i int) { s.e.pods6[p6[i]] = want.pods6[p6[i]] })
	for k := range s.e.pods4 {
		if _, ok := want.pods4[k]; !ok {
			delete(s.e.pods4, k)
			check("pods4-")
		}
	}
	for k := range s.e.pods6 {
		if _, ok := want.pods6[k]; !ok {
			delete(s.e.pods6, k)
			check("pods6-")
		}
	}
	for k := range s.e.dst4 {
		if _, ok := want.dst4[k]; !ok {
			delete(s.e.dst4, k)
			check("dst4-")
		}
	}
	for k := range s.e.dst6 {
		if _, ok := want.dst6[k]; !ok {
			delete(s.e.dst6, k)
			check("dst6-")
		}
	}
}

// During the non-atomic update from one state to another, every packet
// gets the old or the new decision at every step, never a third one
// (the order in syncMaps; group ids from assignIDs).
func TestUpdateOrderOldOrNew(t *testing.T) {
	states := sampleStates()
	for i := range states {
		for j := range states {
			if i == j {
				continue
			}
			from, to := dataplane.Normalize(states[i]), dataplane.Normalize(states[j])
			mf, mt := dataplane.RenderDivert(from), dataplane.RenderDivert(to)
			idsF := assignIDs(groupKeys(mf), nil)
			idsT := assignIDs(groupKeys(mt), idsF)
			s := &sim{e: desiredEntries(mf, idsF)}
			want := desiredEntries(mt, idsT)
			simSync(t, s, want, func(step string) {
				for _, src := range sampleSrcs {
					for _, dst := range sampleDsts {
						od, of := dataplane.ResolveDivert(from, src, dst)
						nd, nf := dataplane.ResolveDivert(to, src, dst)
						gd, gf := s.e.verdict(src, dst)
						if (gd != od || gf != of) && (gd != nd || gf != nf) {
							t.Fatalf("%d->%d at %s: %s -> %s: %v/%v, old %v/%v, new %v/%v", i, j, step, src, dst, gd, gf, od, of, nd, nf)
						}
					}
				}
			})
			for _, src := range sampleSrcs {
				for _, dst := range sampleDsts {
					nd, nf := dataplane.ResolveDivert(to, src, dst)
					if gd, gf := s.e.verdict(src, dst); gd != nd || gf != nf {
						t.Fatalf("%d->%d final: %s -> %s: %v/%v, want %v/%v", i, j, src, dst, gd, gf, nd, nf)
					}
				}
			}
		}
	}
}

// Random states: entries == Resolve.
func TestEntriesProperty(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	pods := map[int][]netip.Addr{4: ma("100.64.0.1", "100.64.0.2", "100.64.0.3"), 6: ma("fd99::1", "fd99::2", "fd99::3")}
	bases := map[int][]string{4: {"0.0.0.0", "10.0.0.0", "10.1.0.0", "172.18.0.0", "198.51.100.0", "255.255.255.0"},
		6: {"::", "fc00::", "fc00:1::", "2001:db8::", "ffff::"}}
	randPfx := func(fam int) netip.Prefix {
		a := netip.MustParseAddr(bases[fam][r.Intn(len(bases[fam]))])
		return netip.PrefixFrom(a, r.Intn(a.BitLen()+1)).Masked()
	}
	for iter := 0; iter < 300; iter++ {
		var s dataplane.State
		for e, n := 0, 1+r.Intn(3); e < n; e++ {
			es := dataplane.EgressState{Name: fmt.Sprintf("e%d", e)}
			for _, fam := range []int{4, 6} {
				f := dataplane.FamilyState{Family: fam, OnUnavailable: []dataplane.UnavailablePolicy{dataplane.UnavailableAllow, dataplane.UnavailableDrop, dataplane.UnavailableHold}[r.Intn(3)]}
				f.EgressIP = netip.MustParseAddr(map[int]string{4: "192.0.2.1", 6: "2001:db8::1"}[fam])
				for _, p := range pods[fam] {
					if r.Intn(2) == 0 {
						f.LocalPodIPs = append(f.LocalPodIPs, p)
					}
				}
				if r.Intn(4) != 0 {
					f.ActiveBlocks = []dataplane.PortRange{{Start: 1024, End: 2047}}
				}
				for k := r.Intn(4); k > 0; k-- {
					f.Destinations = append(f.Destinations, randPfx(fam))
				}
				for k := r.Intn(3); k > 0; k-- {
					f.BypassCIDRs = append(f.BypassCIDRs, randPfx(fam))
				}
				for k := r.Intn(2); k > 0; k-- {
					f.ExcludedCIDRs = append(f.ExcludedCIDRs, randPfx(fam))
				}
				es.Families = append(es.Families, f)
			}
			s.Egresses = append(s.Egresses, es)
		}
		s = dataplane.Normalize(s)
		m := dataplane.RenderDivert(s)
		e := desiredEntries(m, assignIDs(groupKeys(m), nil))
		for _, fam := range []int{4, 6} {
			for k := 0; k < 40; k++ {
				dst := randPfx(fam).Addr()
				if r.Intn(2) == 0 { // the last address of a prefix
					p := randPfx(fam)
					b := p.Addr().AsSlice()
					for bit := p.Bits(); bit < len(b)*8; bit++ {
						b[bit/8] |= 0x80 >> (bit % 8)
					}
					dst, _ = netip.AddrFromSlice(b)
				}
				for _, src := range pods[fam] {
					gd, gf := e.verdict(src, dst)
					wd, wf := dataplane.ResolveDivert(s, src, dst)
					if gd != wd || gf != wf {
						t.Fatalf("iter %d: %s -> %s: %v/%v, Resolve %v/%v\n%+v", iter, src, dst, gd, gf, wd, wf, s)
					}
				}
			}
		}
	}
}
