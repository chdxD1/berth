package dataplane

// In-place updates of the agent's nft table.
//
// The table used to be replaced atomically ("delete table" + definition in
// one transaction). Replacing unregisters and re-registers the base chains'
// netfilter hooks, and every hook unregistration in a network namespace makes
// the kernel drop all packets currently held in any nfqueue of that namespace
// (nfqnl_nf_hook_drop; verified on kernel 7.0, see docs/leak-protection.md).
// Held packets (onUnavailable: Hold) must survive the very update that
// installs their SNAT rule, so the table is updated in place instead, still in
// one transaction (atomic for packets):
//
//	add table; flush table (all rules); flush the sets/maps that stay;
//	delete objects that are no longer rendered; add the full definition.
//
// The base chains are rendered whenever the table exists, so an update never
// deletes one. Counters are kept (adding an existing counter is a no-op).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// nftObjects are the named objects of one table, by kind.
type nftObjects struct {
	Sets, Maps, Chains, Counters []string
	Base                         map[string]bool // base chains (have a hook)
}

// parseNFTObjects extracts the objects of a table from `nft list table`
// output or from a rendered definition (both use one object per
// "\t<kind> <name> {" line at depth one).
func parseNFTObjects(listing string) nftObjects {
	o := nftObjects{Base: map[string]bool{}}
	sc := bufio.NewScanner(strings.NewReader(listing))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	depth, chain := 0, ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if depth == 1 {
			f := strings.Fields(line)
			if len(f) >= 3 && f[len(f)-1] == "{" {
				name := strings.Trim(f[1], `"`)
				switch f[0] {
				case "set":
					o.Sets = append(o.Sets, name)
				case "map":
					o.Maps = append(o.Maps, name)
				case "chain":
					o.Chains = append(o.Chains, name)
					chain = name
				case "counter":
					o.Counters = append(o.Counters, name)
				}
			}
		} else if depth == 2 && chain != "" && strings.HasPrefix(line, "type ") && strings.Contains(line, " hook ") {
			o.Base[chain] = true
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 1 {
			chain = ""
		}
	}
	return o
}

// nftUpdateScript returns the transaction that turns the existing table (cur)
// into def without deleting and re-creating the table. With exists=false it
// is def itself.
func nftUpdateScript(def string, cur nftObjects, exists bool) string {
	if !exists {
		return def
	}
	want := parseNFTObjects(def)
	t := NFTFamily + " " + NFTTable
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s\n", t)
	fmt.Fprintf(&b, "flush table %s\n", t)
	for _, n := range cur.Sets {
		if slices.Contains(want.Sets, n) {
			fmt.Fprintf(&b, "flush set %s %s\n", t, n)
		} else {
			fmt.Fprintf(&b, "delete set %s %s\n", t, n)
		}
	}
	for _, n := range cur.Maps {
		if slices.Contains(want.Maps, n) {
			fmt.Fprintf(&b, "flush map %s %s\n", t, n)
		} else {
			fmt.Fprintf(&b, "delete map %s %s\n", t, n)
		}
	}
	// regular chains first: base chains are only deleted if they are no longer
	// rendered at all (an older agent's table), which unregisters their hook
	for _, base := range []bool{false, true} {
		for _, n := range cur.Chains {
			if cur.Base[n] == base && !slices.Contains(want.Chains, n) {
				fmt.Fprintf(&b, "delete chain %s %s\n", t, n)
			}
		}
	}
	for _, n := range cur.Counters {
		if !slices.Contains(want.Counters, n) {
			fmt.Fprintf(&b, "delete counter %s %s\n", t, n)
		}
	}
	b.WriteString(def)
	return b.String()
}

// replaceScript is the fallback: delete and re-create the table atomically.
func replaceScript(def string) string {
	t := NFTFamily + " " + NFTTable
	return "table " + t + "\ndelete table " + t + "\n" + def
}

// ParseCounters parses `nft -j list counters table ...` into name -> packets.
func ParseCounters(out string) (map[string]uint64, error) {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, err
	}
	m := map[string]uint64{}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			m[e.Counter.Name] = e.Counter.Packets
		}
	}
	return m, nil
}

// canonicalListing sorts the top-level objects of an `nft list table`
// listing, so that two listings of the same ruleset compare equal no matter
// in which order the objects were created (in-place updates append new
// objects at the end).
func canonicalListing(listing string) string {
	var objs []string
	var cur strings.Builder
	depth := 0
	head, tail := "", ""
	for _, line := range strings.Split(listing, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case depth == 0:
			if t != "" {
				head += line + "\n"
			}
		case depth == 1 && t == "}":
			tail = line + "\n"
		case depth >= 1 && !(depth == 1 && t == ""):
			cur.WriteString(line + "\n")
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
		if depth == 1 && cur.Len() > 0 && !strings.HasSuffix(t, "{") {
			objs = append(objs, cur.String())
			cur.Reset()
		}
	}
	slices.Sort(objs)
	return head + strings.Join(objs, "") + tail
}
