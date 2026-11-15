package main

// "divertctl sync": PoC stand-in for the agent. Mirrors the agent's nft table
// (pod sets and the flattened destination / guard maps of every pod group)
// into the BPF maps, once or in a loop. The real integration would feed the
// maps from dataplane.State directly (docs/cilium-ebpf.md).

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
)

var setRe = regexp.MustCompile(`^g(\d+)_v([46])_(pods|dst|guard)$`)

type ival struct {
	lo, hi netip.Addr
	act    uint32
}

func parseElem(e any) (netip.Addr, netip.Addr, bool) {
	switch v := e.(type) {
	case string:
		a, err := netip.ParseAddr(v)
		return a, a, err == nil
	case map[string]any:
		if r, ok := v["range"].([]any); ok && len(r) == 2 {
			lo, e1 := netip.ParseAddr(r[0].(string))
			hi, e2 := netip.ParseAddr(r[1].(string))
			return lo, hi, e1 == nil && e2 == nil
		}
		if p, ok := v["prefix"].(map[string]any); ok {
			a, err := netip.ParseAddr(p["addr"].(string))
			if err != nil {
				return a, a, false
			}
			pr := netip.PrefixFrom(a, int(p["len"].(float64))).Masked()
			return pr.Addr(), lastAddr(pr), true
		}
	}
	return netip.Addr{}, netip.Addr{}, false
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// rangeToPrefixes splits [lo, hi] into CIDRs.
func rangeToPrefixes(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for {
		bits := lo.BitLen()
		for bits > 0 {
			p := netip.PrefixFrom(lo, bits-1).Masked()
			if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
				break
			}
			bits--
		}
		p := netip.PrefixFrom(lo, bits)
		out = append(out, p)
		l := lastAddr(p)
		if l.Compare(hi) >= 0 || !l.Next().IsValid() {
			return out
		}
		lo = l.Next()
	}
}

// merge ORs the actions of overlapping intervals (sweep over boundaries).
func merge(iv []ival) []ival {
	type pt struct {
		a     netip.Addr
		start bool
		act   uint32
	}
	var bounds []netip.Addr
	for _, x := range iv {
		bounds = append(bounds, x.lo)
		if n := x.hi.Next(); n.IsValid() {
			bounds = append(bounds, n)
		}
	}
	sort.Slice(bounds, func(i, j int) bool { return bounds[i].Less(bounds[j]) })
	var out []ival
	for i, b := range bounds {
		if i > 0 && b == bounds[i-1] {
			continue
		}
		var end netip.Addr
		for j := i + 1; j < len(bounds); j++ {
			if bounds[j] != b {
				end = bounds[j].Prev()
				break
			}
		}
		if !end.IsValid() {
			end = lastAddr(netip.PrefixFrom(b, 0))
		}
		var act uint32
		for _, x := range iv {
			if !b.Less(x.lo) && !x.hi.Less(b) {
				act |= x.act
			}
		}
		if act != 0 {
			out = append(out, ival{b, end, act})
		}
	}
	return out
}

func lpmKey(group uint32, p netip.Prefix) string {
	var k bytes.Buffer
	binary.Write(&k, binary.LittleEndian, uint32(32+p.Bits()))
	binary.Write(&k, binary.LittleEndian, group)
	k.Write(p.Addr().AsSlice())
	return k.String()
}

func syncOnce() (string, error) {
	out, err := exec.Command("nft", "-j", "list", "table", "inet", "berth").Output()
	desired := map[string]map[string]uint32{"pods4": {}, "pods6": {}, "dst4": {}, "dst6": {}}
	if err == nil {
		var doc struct {
			Nftables []map[string]json.RawMessage `json:"nftables"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			return "", err
		}
		ivs := map[string][]ival{} // "4/1" -> intervals
		for _, o := range doc.Nftables {
			raw, ok := o["set"]
			if !ok {
				raw, ok = o["map"]
			}
			if !ok {
				continue
			}
			var s struct {
				Name string `json:"name"`
				Elem []any  `json:"elem"`
			}
			if json.Unmarshal(raw, &s) != nil {
				continue
			}
			m := setRe.FindStringSubmatch(s.Name)
			if m == nil {
				continue
			}
			gi, _ := strconv.Atoi(m[1])
			group, fam := uint32(gi+1), m[2]
			for _, e := range s.Elem {
				if pair, ok := e.([]any); ok && len(pair) == 2 { // map: [key, verdict]
					e = pair[0]
				}
				lo, hi, ok := parseElem(e)
				if !ok {
					continue
				}
				switch m[3] {
				case "pods":
					desired["pods"+fam][string(lo.AsSlice())] = group
				case "dst":
					ivs[fam+"/"+m[1]] = append(ivs[fam+"/"+m[1]], ival{lo, hi, 1})
				case "guard":
					ivs[fam+"/"+m[1]] = append(ivs[fam+"/"+m[1]], ival{lo, hi, 3})
				}
			}
			_ = group
		}
		for k, iv := range ivs {
			fam := k[:1]
			gi, _ := strconv.Atoi(k[2:])
			for _, x := range merge(iv) {
				for _, p := range rangeToPrefixes(x.lo, x.hi) {
					desired["dst"+fam][lpmKey(uint32(gi+1), p)] = x.act
				}
			}
		}
	} // no table: everything removed
	var summary string
	for _, name := range []string{"pods4", "pods6", "dst4", "dst6"} {
		m := openMap(name)
		have := map[string]uint32{}
		it := m.Iterate()
		var k []byte
		var v uint32
		for it.Next(&k, &v) {
			have[string(k)] = v
		}
		add, del := 0, 0
		for k, v := range desired[name] { // add before delete: no gap
			if hv, ok := have[k]; !ok || hv != v {
				if err := m.Update([]byte(k), v, ebpf.UpdateAny); err != nil {
					return "", fmt.Errorf("%s update: %w", name, err)
				}
				add++
			}
		}
		for k := range have {
			if _, ok := desired[name][k]; !ok {
				if err := m.Delete([]byte(k)); err != nil {
					return "", fmt.Errorf("%s delete: %w", name, err)
				}
				del++
			}
		}
		m.Close()
		summary += fmt.Sprintf("%s=%d(+%d/-%d) ", name, len(desired[name]), add, del)
	}
	return summary, nil
}

// syncLoop syncs on every nftables change event ("nft monitor", so the BPF
// maps follow the agent's table within milliseconds) and every interval.
func syncLoop(interval time.Duration, once bool) {
	kick := make(chan struct{}, 1)
	if !once {
		go func() {
			for {
				cmd := exec.Command("nft", "monitor")
				out, err := cmd.StdoutPipe()
				if err == nil && cmd.Start() == nil {
					buf := make([]byte, 4096)
					for {
						if _, err := out.Read(buf); err != nil {
							break
						}
						select {
						case kick <- struct{}{}:
						default:
						}
					}
					cmd.Wait()
				}
				time.Sleep(time.Second)
			}
		}()
	}
	last := ""
	for {
		s, err := syncOnce()
		if err != nil {
			fmt.Println(time.Now().Format(time.RFC3339), "sync error:", err)
		} else if s != last || once {
			fmt.Println(time.Now().Format(time.RFC3339), s)
			last = s
		}
		if once {
			return
		}
		select {
		case <-kick:
		case <-time.After(interval):
		}
	}
}
