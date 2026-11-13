package dataplane

// The Linux dataplane: a thin execution layer around the pure Render /
// MakePlan functions. It shells out to nft, ip and conntrack and writes
// sysctls under /proc/sys. All system access goes through System so tests
// can fake it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// System is the host access used by the Linux dataplane.
type System interface {
	// Run executes name with args, feeding stdin, and returns stdout. A non-zero
	// exit returns an error that includes stderr.
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
	ReadSysctl(path string) (string, error)
	WriteSysctl(path, value string) error
}

// Announcer tells neighbours that this node now answers for ip on dev
// (gratuitous ARP / unsolicited neighbour advertisement).
type Announcer interface {
	Announce(ctx context.Context, dev string, ip netip.Addr)
}

// ExecSystem is the real System.
type ExecSystem struct{ ProcSys string } // default /proc/sys

// Run implements System.
func (e ExecSystem) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func (e ExecSystem) path(p string) string {
	root := e.ProcSys
	if root == "" {
		root = "/proc/sys"
	}
	return filepath.Join(root, filepath.FromSlash(p))
}

// ReadSysctl implements System.
func (e ExecSystem) ReadSysctl(p string) (string, error) {
	b, err := os.ReadFile(e.path(p))
	return strings.TrimSpace(string(b)), err
}

// WriteSysctl implements System.
func (e ExecSystem) WriteSysctl(p, v string) error { return os.WriteFile(e.path(p), []byte(v), 0o644) }

// Linux implements Dataplane on a Linux host (agent runs with hostNetwork and
// CAP_NET_ADMIN / privileged).
type Linux struct {
	Sys      System
	Announce Announcer
	Opt      Options
	// UsageTTL bounds how long one conntrack dump per egress IP is reused.
	UsageTTL time.Duration
	Now      func() time.Time

	mu       sync.Mutex
	lastNFT  string // rendered script applied last
	lastList string // `nft -s list table` right after that apply
	ctCache  map[netip.Addr]ctCacheEntry
}

type ctCacheEntry struct {
	at      time.Time
	entries []ctEntry
}

// NewLinux returns the Linux dataplane with default options. It does not touch
// the system until Apply / Usage / Cleanup is called.
func NewLinux() (Dataplane, error) { return NewLinuxWithOptions(DefaultOptions()) }

// NewLinuxWithOptions returns the Linux dataplane with the given options.
func NewLinuxWithOptions(opt Options) (*Linux, error) {
	if err := opt.validate(); err != nil {
		return nil, err
	}
	return &Linux{Sys: ExecSystem{}, Announce: NewAnnouncer(), Opt: opt, UsageTTL: 3 * time.Second}, nil
}

func (l *Linux) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Linux) ip(ctx context.Context, args ...string) (string, error) {
	return l.Sys.Run(ctx, "", "ip", args...)
}

// Facts gathers the host properties rendering needs.
func (l *Linux) Facts(ctx context.Context) (Facts, error) {
	out, err := l.ip(ctx, "-j", "-d", "addr", "show")
	if err != nil {
		return Facts{}, err
	}
	links, err := ParseLinks(out)
	if err != nil {
		return Facts{}, err
	}
	f := Facts{Links: links}
	if out, err := l.ip(ctx, "-4", "-j", "route", "show", "default"); err == nil {
		f.DefaultDev4 = ParseDefaultDev(out)
	}
	if out, err := l.ip(ctx, "-6", "-j", "route", "show", "default"); err == nil {
		f.DefaultDev6 = ParseDefaultDev(out)
	}
	return f, nil
}

// Current lists the agent-owned routes, rules and proxy entries.
func (l *Linux) Current(ctx context.Context) (Current, error) {
	var c Current
	for _, fam := range []int{4, 6} {
		ff := famFlag(fam)
		out, err := l.ip(ctx, ff, "route", "show", "table", "all", "proto", fmt.Sprint(RouteProto))
		if err != nil {
			return c, err
		}
		rs, err := ParseRoutes(fam, out)
		if err != nil {
			return c, err
		}
		c.Routes = append(c.Routes, rs...)
		if out, err = l.ip(ctx, ff, "-j", "rule", "show"); err != nil {
			return c, err
		}
		rules, err := ParseRules(fam, out)
		if err != nil {
			return c, err
		}
		c.Rules = append(c.Rules, rules...)
		if out, err = l.ip(ctx, ff, "-j", "neigh", "show", "proxy"); err != nil {
			return c, err
		}
		ps, err := ParseProxies(out)
		if err != nil {
			return c, err
		}
		c.Proxies = append(c.Proxies, ps...)
	}
	return c, nil
}

func benignDeleteErr(err error) bool {
	s := err.Error()
	for _, m := range []string{"No such file", "No such process", "Cannot find device", "does not exist", "No such device"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func (l *Linux) run(ctx context.Context, cmds []Cmd, tolerant bool) error {
	var errs []error
	for _, c := range cmds {
		if _, err := l.Sys.Run(ctx, "", c[0], c[1:]...); err != nil {
			if tolerant && benignDeleteErr(err) {
				continue
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (l *Linux) sysctls(ss []Sysctl) error {
	var errs []error
	for _, s := range ss {
		if cur, err := l.Sys.ReadSysctl(s.Path); err == nil && cur == s.Value {
			continue
		}
		if err := l.Sys.WriteSysctl(s.Path, s.Value); err != nil {
			errs = append(errs, fmt.Errorf("sysctl %s=%s: %w", s.Path, s.Value, err))
		}
	}
	return errors.Join(errs...)
}

func (l *Linux) listTable(ctx context.Context) (string, bool) {
	out, err := l.Sys.Run(ctx, "", "nft", "-s", "list", "table", NFTFamily, NFTTable)
	if err != nil {
		return "", false
	}
	return out, true
}

// syncNFT updates the table in place (nftUpdateScript) when the rendered
// definition changed or the kernel copy drifted from what was applied.
// Skipping unchanged updates keeps the ruleset generation stable; in-place
// updates keep the counters and never unregister a hook (held packets).
func (l *Linux) syncNFT(ctx context.Context, script string) error {
	listing, exists := l.listTable(ctx)
	if script == "" {
		l.lastNFT, l.lastList = "", ""
		if !exists {
			return nil
		}
		if _, err := l.Sys.Run(ctx, "", "nft", "delete", "table", NFTFamily, NFTTable); err != nil && !benignDeleteErr(err) {
			return err
		}
		return nil
	}
	if exists && script == l.lastNFT && listing == l.lastList {
		return nil
	}
	if exists && l.lastNFT == "" && l.adoptable(ctx, script, listing) {
		// First sync of this process (agent restart) and the kernel already
		// has exactly the rendered table: keep it instead of replacing it, so
		// its counters (sid_rx) survive restarts and nothing is reloaded.
		l.lastNFT, l.lastList = script, listing
		return nil
	}
	upd := nftUpdateScript(script, parseNFTObjects(listing), exists)
	if _, err := l.Sys.Run(ctx, upd, "nft", "-f", "-"); err != nil {
		if !exists {
			l.lastNFT = ""
			return err
		}
		// e.g. an object whose type changed: fall back to the atomic replace
		// (drops held packets, see nftupdate.go)
		log.FromContext(ctx).WithName("dataplane").Info("in-place nft update failed, replacing the table", "error", err.Error())
		if _, err2 := l.Sys.Run(ctx, replaceScript(script), "nft", "-f", "-"); err2 != nil {
			l.lastNFT = ""
			return errors.Join(err, err2)
		}
	}
	l.lastNFT = script
	l.lastList, _ = l.listTable(ctx)
	return nil
}

// adoptable reports whether the existing table (listing, `nft -s list table`)
// is exactly what script produces. The script is loaded into a throwaway
// network namespace and listed there, so the comparison is between two
// nft listings of the same nft/kernel (objects sorted: in-place updates
// append new objects). Any error means "no" (the table is then updated).
func (l *Linux) adoptable(ctx context.Context, script, listing string) bool {
	if listing == "" {
		return false
	}
	canon, err := l.Sys.Run(ctx, script, "unshare", "--net", "--", "sh", "-c",
		fmt.Sprintf("nft -f - && nft -s list table %s %s", NFTFamily, NFTTable))
	return err == nil && canon != "" && canonicalListing(canon) == canonicalListing(listing)
}

// Counters returns the packet counts of the table's named counters (empty if
// the table does not exist).
func (l *Linux) Counters(ctx context.Context) (map[string]uint64, error) {
	out, err := l.Sys.Run(ctx, "", "nft", "-j", "list", "counters", "table", NFTFamily, NFTTable)
	if err != nil {
		if benignDeleteErr(err) {
			return map[string]uint64{}, nil
		}
		return nil, err
	}
	return ParseCounters(out)
}

// Apply implements Dataplane.
func (l *Linux) Apply(ctx context.Context, s State) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	logger := log.FromContext(ctx).WithName("dataplane")
	s = Normalize(s)
	l.ctCache = nil

	facts, err := l.Facts(ctx)
	if err != nil {
		return err
	}
	d, err := Render(s, l.Opt, facts)
	if err != nil {
		return err
	}
	for _, w := range d.Warnings {
		logger.Info("warning", "detail", w)
	}
	cur, err := l.Current(ctx)
	if err != nil {
		return err
	}
	p := MakePlan(d, facts.Links, cur)

	var errs []error
	if err := l.run(ctx, p.Links, false); err != nil {
		errs = append(errs, err)
	}
	if err := l.sysctls(d.Sysctls); err != nil {
		errs = append(errs, err)
	}
	if err := l.run(ctx, p.Adds, false); err != nil {
		errs = append(errs, err)
	}
	if err := l.syncNFT(ctx, d.NFT); err != nil {
		errs = append(errs, err)
	}
	if err := l.run(ctx, p.Deletes, true); err != nil {
		errs = append(errs, err)
	}
	if l.Announce != nil {
		for _, x := range p.Added {
			l.Announce.Announce(ctx, x.Dev, x.Addr)
		}
	}
	if len(p.Links)+len(p.Deletes)+len(p.Added) > 0 {
		logger.Info("dataplane changed", "source", d.Source, "gateway", d.Gateway, "remotes", len(d.Remotes),
			"linkCmds", len(p.Links), "deletes", len(p.Deletes), "newProxies", len(p.Added))
	}
	return errors.Join(errs...)
}

// Usage implements Dataplane: live conntrack entries whose reply destination is
// (egressIP, port / echo id in r). One dump per egress IP is cached briefly so
// that the per-block calls of one sync share it.
func (l *Linux) Usage(ctx context.Context, egressIP netip.Addr, r PortRange) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.ctCache == nil {
		l.ctCache = map[netip.Addr]ctCacheEntry{}
	}
	c, ok := l.ctCache[egressIP]
	if !ok || now.Sub(c.at) > l.UsageTTL {
		fam := "ipv4"
		if egressIP.Is6() {
			fam = "ipv6"
		}
		out, err := l.Sys.Run(ctx, "", "conntrack", "-L", "-f", fam, "--reply-dst", egressIP.String())
		if err != nil {
			return 0, err
		}
		c = ctCacheEntry{at: now, entries: ParseConntrack(out)}
		l.ctCache[egressIP] = c
	}
	return countUsage(c.entries, egressIP, r), nil
}

// Cleanup implements Dataplane: removes the nft table, every route / rule /
// proxy entry with protocol RouteProto and every srv6nat-* device. Sysctls are
// left as they are.
func (l *Linux) Cleanup(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	if err := l.syncNFT(ctx, ""); err != nil {
		errs = append(errs, err)
	}
	facts, err := l.Facts(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	cur, err := l.Current(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	if err := l.run(ctx, CleanupPlan(facts.Links, cur).Deletes, true); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
