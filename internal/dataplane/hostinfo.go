package dataplane

// Parsing of `ip -j` output into Facts / Current. Pure functions.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Current is the agent-owned kernel state found on the host.
type Current struct {
	Routes  []Route // only Family/Table/Dst are set
	Rules   []Rule
	Proxies []Proxy
}

type ipLink struct {
	IfName   string   `json:"ifname"`
	Flags    []string `json:"flags"`
	MTU      int      `json:"mtu"`
	Address  string   `json:"address"`
	LinkInfo *struct {
		InfoKind string          `json:"info_kind"`
		InfoData json.RawMessage `json:"info_data"`
	} `json:"linkinfo"`
	AddrInfo []struct {
		Family    string `json:"family"`
		Local     string `json:"local"`
		PrefixLen int    `json:"prefixlen"`
	} `json:"addr_info"`
}

// ParseLinks parses `ip -j -d addr show`.
func ParseLinks(out string) ([]LinkFact, error) {
	var raw []ipLink
	if err := json.Unmarshal([]byte(orEmpty(out)), &raw); err != nil {
		return nil, fmt.Errorf("parse ip addr json: %w", err)
	}
	var links []LinkFact
	for _, l := range raw {
		lf := LinkFact{Name: l.IfName, MTU: l.MTU, MAC: l.Address}
		for _, f := range l.Flags {
			if f == "UP" {
				lf.Up = true
			}
		}
		if l.LinkInfo != nil {
			lf.Kind = l.LinkInfo.InfoKind
			if lf.Kind == "vrf" && len(l.LinkInfo.InfoData) > 0 {
				var d struct {
					Table int `json:"table"`
				}
				_ = json.Unmarshal(l.LinkInfo.InfoData, &d)
				lf.Table = d.Table
			}
		}
		for _, a := range l.AddrInfo {
			ip, err := netip.ParseAddr(a.Local)
			if err != nil {
				continue
			}
			lf.Addrs = append(lf.Addrs, netip.PrefixFrom(ip, a.PrefixLen))
		}
		links = append(links, lf)
	}
	return links, nil
}

// ParseDefaultDev returns the device of the first default route in
// `ip -j route show default`.
func ParseDefaultDev(out string) string {
	var raw []struct {
		Dev string `json:"dev"`
	}
	if json.Unmarshal([]byte(orEmpty(out)), &raw) != nil {
		return ""
	}
	for _, r := range raw {
		if r.Dev != "" {
			return r.Dev
		}
	}
	return ""
}

func orEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "[]"
	}
	return s
}

func parseTable(s string) (int, error) {
	switch s {
	case "", "main":
		return 254, nil
	case "local":
		return 255, nil
	case "default":
		return 253, nil
	}
	return strconv.Atoi(s)
}

// ParseRoutes parses the text output of `ip -<fam> route show table all proto 83`.
// Text is used instead of -j because iproute2 (6.1) emits a duplicate "dst"
// key for "encap ip6 dst ..." routes, which JSON decoders resolve to the
// encap destination instead of the route prefix.
func ParseRoutes(fam int, out string) ([]Route, error) {
	var rs []Route
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		dst := f[0]
		switch dst {
		case "unicast", "local", "broadcast", "multicast", "blackhole", "unreachable", "prohibit", "throw", "anycast":
			if len(f) < 2 {
				continue
			}
			dst = f[1]
		}
		tbl := ""
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "table" {
				tbl = f[i+1]
			}
		}
		t, err := parseTable(tbl)
		if err != nil {
			return nil, fmt.Errorf("route table %q: %w", tbl, err)
		}
		var p netip.Prefix
		switch {
		case dst == "default" && fam == 4:
			p = netip.MustParsePrefix("0.0.0.0/0")
		case dst == "default":
			p = netip.MustParsePrefix("::/0")
		case strings.Contains(dst, "/"):
			if p, err = netip.ParsePrefix(dst); err != nil {
				return nil, err
			}
		default:
			a, err := netip.ParseAddr(dst)
			if err != nil {
				return nil, fmt.Errorf("route %q: %w", line, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		rs = append(rs, Route{Family: fam, Table: t, Dst: p.Masked()})
	}
	return rs, nil
}

func parseHex32(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 32)
	return uint32(v), err
}

// ParseRules parses `ip -<fam> -j rule show` and keeps rules with protocol 83.
func ParseRules(fam int, out string) ([]Rule, error) {
	var raw []struct {
		Priority int    `json:"priority"`
		IIF      string `json:"iif"`
		FwMark   string `json:"fwmark"`
		FwMask   string `json:"fwmask"`
		Table    string `json:"table"`
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal([]byte(orEmpty(out)), &raw); err != nil {
		return nil, fmt.Errorf("parse ip rule json: %w", err)
	}
	var rs []Rule
	for _, r := range raw {
		if r.Protocol != strconv.Itoa(RouteProto) {
			continue
		}
		t, err := parseTable(r.Table)
		if err != nil {
			return nil, err
		}
		m, err := parseHex32(r.FwMark)
		if err != nil {
			return nil, err
		}
		k, err := parseHex32(r.FwMask)
		if err != nil {
			return nil, err
		}
		if r.FwMark != "" && r.FwMask == "" {
			k = 0xffffffff
		}
		rs = append(rs, Rule{Family: fam, Pref: r.Priority, IIF: r.IIF, Mark: m, MarkMask: k, Table: t})
	}
	return rs, nil
}

// ParseProxies parses `ip -<fam> -j neigh show proxy` and keeps entries with protocol 83.
func ParseProxies(out string) ([]Proxy, error) {
	var raw []struct {
		Dst      string `json:"dst"`
		Dev      string `json:"dev"`
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal([]byte(orEmpty(out)), &raw); err != nil {
		return nil, fmt.Errorf("parse ip neigh json: %w", err)
	}
	var ps []Proxy
	for _, r := range raw {
		if r.Protocol != strconv.Itoa(RouteProto) {
			continue
		}
		a, err := netip.ParseAddr(r.Dst)
		if err != nil {
			continue
		}
		ps = append(ps, Proxy{Addr: a, Dev: r.Dev})
	}
	return ps, nil
}
