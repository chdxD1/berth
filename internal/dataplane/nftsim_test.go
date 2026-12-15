// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// nftSim is an in-memory nftables table that applies planNFT operations
// with the kernel's reference rules (a set, chain or counter cannot be
// deleted while referenced, a base chain keeps its hook, rules may only
// reference existing objects). Sets go through the kernel element encoding
// and back (nftRawElems / elemsFromRaw), as a netlink round trip would.
// A failing batch leaves the table unchanged (transaction semantics).
type nftSim struct {
	live    *nftTable
	log     *[]string // applied operations, in order
	fail    error     // next Apply fails with this error (once)
	applied int       // number of successful transactions
	// hookChanges counts base chains deleted or re-created (netfilter hook
	// unregistrations) over the simulator's lifetime.
	hookChanges int
}

func roundTrip(s *nftSet) *nftSet {
	c := *s
	if c.interval() {
		c.Elems = elemsFromRaw(s.nftRawElems())
	} else {
		c.Elems = slices.Clone(s.Elems)
		c.normalizeElems()
	}
	return &c
}

func cloneTable(t *nftTable) *nftTable {
	if t == nil {
		return nil
	}
	out := &nftTable{Counters: slices.Clone(t.Counters)}
	for _, s := range t.Sets {
		c := *s
		c.Elems = slices.Clone(s.Elems)
		out.Sets = append(out.Sets, &c)
	}
	for _, ch := range t.Chains {
		c := *ch
		if ch.Base != nil {
			b := *ch.Base
			c.Base = &b
		}
		c.Rules = nil
		for _, r := range ch.Rules {
			c.Rules = append(c.Rules, nftRule{Exprs: slices.Clone(r.Exprs)})
		}
		out.Chains = append(out.Chains, &c)
	}
	return out
}

func (s *nftSim) Read(context.Context) (*nftTable, error) { return cloneTable(s.live), nil }

func (s *nftSim) Counters(context.Context) (map[string]uint64, error) {
	m := map[string]uint64{}
	if s.live != nil {
		for _, c := range s.live.Counters {
			m[c] = 0
		}
	}
	return m, nil
}

func (s *nftSim) Apply(_ context.Context, ops []nftOp) error {
	if s.fail != nil {
		err := s.fail
		s.fail = nil
		return err
	}
	t := cloneTable(s.live)
	hooks := 0
	for _, op := range ops {
		if err := simApply(&t, op, &hooks); err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	if s.log != nil {
		for _, op := range ops {
			*s.log = append(*s.log, "nft "+op.String())
		}
	}
	s.live = t
	s.applied++
	s.hookChanges += hooks
	return nil
}

func (t *nftTable) chain(name string) (*nftChain, int) {
	for i, c := range t.Chains {
		if c.Name == name {
			return c, i
		}
	}
	return nil, -1
}

func (t *nftTable) set(name string) (*nftSet, int) {
	for i, c := range t.Sets {
		if c.Name == name {
			return c, i
		}
	}
	return nil, -1
}

// refs reports whether anything in t references the chain / set / counter.
func (t *nftTable) refs(kind, name string) bool {
	jumps := func(v *nftVerdict) bool {
		return v != nil && (v.Code == nftJump || v.Code == nftGoto) && v.Chain == name
	}
	for _, s := range t.Sets {
		for _, e := range s.Elems {
			if kind == "chain" && jumps(e.Verdict) {
				return true
			}
		}
	}
	for _, c := range t.Chains {
		for _, r := range c.Rules {
			for _, e := range r.Exprs {
				switch {
				case kind == "chain" && e.Op == "verdict" && jumps(e.Verdict):
					return true
				case kind == "chain" && e.Op == "lookup" && e.Set != nil && slices.ContainsFunc(e.Set.Elems, func(x nftElem) bool { return jumps(x.Verdict) }):
					return true
				case kind == "set" && e.Op == "lookup" && e.Set == nil && e.Name == name:
					return true
				case kind == "counter" && e.Op == "objref" && e.Name == name:
					return true
				}
			}
		}
	}
	return false
}

func simApply(tp **nftTable, op nftOp, hooks *int) error {
	t := *tp
	if t == nil && op.Kind != opAddTable {
		return fmt.Errorf("no such table")
	}
	switch op.Kind {
	case opAddTable:
		if t == nil {
			*tp = &nftTable{}
		}
	case opDelTable:
		for _, c := range t.Chains {
			if c.Base != nil {
				*hooks++
			}
		}
		*tp = nil
	case opAddCounter:
		if !slices.Contains(t.Counters, op.Name) {
			t.Counters = append(t.Counters, op.Name)
		}
	case opDelCounter:
		if t.refs("counter", op.Name) {
			return fmt.Errorf("counter %s in use", op.Name)
		}
		i := slices.Index(t.Counters, op.Name)
		if i < 0 {
			return fmt.Errorf("no such counter")
		}
		t.Counters = slices.Delete(t.Counters, i, i+1)
	case opAddChain:
		if c, _ := t.chain(op.Name); c != nil {
			if (c.Base == nil) != (op.Chain.Base == nil) || (c.Base != nil && (c.Base.Hook != op.Chain.Base.Hook || c.Base.Prio != op.Chain.Base.Prio || c.Base.Type != op.Chain.Base.Type)) {
				return fmt.Errorf("chain %s exists with another hook", op.Name)
			}
			if c.Base != nil {
				c.Base.Policy = op.Chain.Base.Policy
			}
			return nil
		}
		c := &nftChain{Name: op.Name}
		if op.Chain.Base != nil {
			b := *op.Chain.Base
			c.Base = &b
			*hooks++
		}
		t.Chains = append(t.Chains, c)
	case opDelChain:
		c, i := t.chain(op.Name)
		if c == nil {
			return fmt.Errorf("no such chain")
		}
		if len(c.Rules) > 0 || t.refs("chain", op.Name) {
			return fmt.Errorf("chain %s in use", op.Name)
		}
		if c.Base != nil {
			*hooks++
		}
		t.Chains = slices.Delete(t.Chains, i, i+1)
	case opFlushChain:
		c, _ := t.chain(op.Name)
		if c == nil {
			return fmt.Errorf("no such chain")
		}
		c.Rules = nil
	case opAddSet:
		if s, _ := t.set(op.Name); s != nil {
			return fmt.Errorf("set %s exists", op.Name)
		}
		for _, e := range op.Set.Elems {
			if e.Verdict != nil && e.Verdict.Code == nftJump {
				if c, _ := t.chain(e.Verdict.Chain); c == nil {
					return fmt.Errorf("set %s: no chain %s", op.Name, e.Verdict.Chain)
				}
			}
		}
		t.Sets = append(t.Sets, roundTrip(op.Set))
	case opDelSet:
		s, i := t.set(op.Name)
		if s == nil {
			return fmt.Errorf("no such set")
		}
		if t.refs("set", op.Name) {
			return fmt.Errorf("set %s in use", op.Name)
		}
		t.Sets = slices.Delete(t.Sets, i, i+1)
	case opFlushSet:
		s, _ := t.set(op.Name)
		if s == nil {
			return fmt.Errorf("no such set")
		}
		s.Elems = nil
	case opAddElems:
		s, _ := t.set(op.Name)
		if s == nil {
			return fmt.Errorf("no such set")
		}
		if len(s.Elems) > 0 {
			return fmt.Errorf("simulator: elements are only added to empty sets")
		}
		s.Elems = roundTrip(op.Set).Elems
	case opAddRule:
		c, _ := t.chain(op.Name)
		if c == nil {
			return fmt.Errorf("no such chain %s", op.Name)
		}
		r := nftRule{}
		for _, e := range op.Rule.Exprs {
			switch {
			case e.Op == "lookup" && e.Set == nil:
				if s, _ := t.set(e.Name); s == nil {
					return fmt.Errorf("rule references missing set %s", e.Name)
				}
			case e.Op == "lookup":
				e.Set = roundTrip(e.Set)
			case e.Op == "objref" && !slices.Contains(t.Counters, e.Name):
				return fmt.Errorf("rule references missing counter %s", e.Name)
			}
			r.Exprs = append(r.Exprs, e)
		}
		c.Rules = append(c.Rules, r)
	default:
		return fmt.Errorf("unknown op")
	}
	return nil
}

// opStrings renders ops for assertions.
func opStrings(ops []nftOp) string {
	var s []string
	for _, o := range ops {
		s = append(s, o.String())
	}
	return strings.Join(s, "\n")
}
