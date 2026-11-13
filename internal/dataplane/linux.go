package dataplane

// The Linux dataplane: a thin execution layer around the pure Render /
// MakePlan functions. Devices, routes, rules and proxy neighbour entries are
// programmed over rtnetlink (Netlink), conntrack is read and cleaned over
// ctnetlink (Conntrack), sysctls are written under /proc/sys. The only
// external binary is nft (System.Run): the table is loaded with `nft -f` as
// one atomic transaction. All host access goes through these interfaces so
// tests can fake it.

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

// System is the nft and sysctl access of the Linux dataplane.
type System interface {
	// Run executes name with args, feeding stdin, and returns stdout. A non-zero
	// exit returns an error that includes stderr.
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
	// RunScratch runs the commands one after another in a new, empty network
	// namespace and returns the stdout of the last one.
	RunScratch(ctx context.Context, cmds ...ScratchCmd) (string, error)
	ReadSysctl(path string) (string, error)
	WriteSysctl(path, value string) error
}

// ScratchCmd is one command of System.RunScratch.
type ScratchCmd struct {
	Stdin string
	Args  []string // Args[0] is the binary
}

func (c ScratchCmd) String() string { return strings.Join(c.Args, " ") }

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

// RunScratch implements System.
func (e ExecSystem) RunScratch(ctx context.Context, cmds ...ScratchCmd) (string, error) {
	var out string
	err := runInScratchNetns(func() error {
		for _, c := range cmds {
			var err error
			if out, err = e.Run(ctx, c.Stdin, c.Args[0], c.Args[1:]...); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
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
	NL       Netlink
	CT       Conntrack
	Announce Announcer
	Opt      Options
	// UsageTTL bounds how long one conntrack dump per egress IP is reused.
	UsageTTL time.Duration
	Now      func() time.Time

	mu        sync.Mutex
	lastNFT   string // rendered script applied last
	lastList  string // `nft -s list table` right after that apply
	ctCache   map[netip.Addr]ctCacheEntry
	ctLogOnce [2]sync.Once // per family: log the conntrack filter mode once
}

type ctCacheEntry struct {
	at    time.Time
	ports []uint16 // sorted reply ports / echo ids of the entries with reply destination = the egress IP
}

// NewLinux returns the Linux dataplane with default options. It does not touch
// the system until Apply / Usage / Cleanup is called.
func NewLinux() (Dataplane, error) { return NewLinuxWithOptions(DefaultOptions()) }

// NewLinuxWithOptions returns the Linux dataplane with the given options.
func NewLinuxWithOptions(opt Options) (*Linux, error) {
	if err := opt.validate(); err != nil {
		return nil, err
	}
	return &Linux{Sys: ExecSystem{}, NL: newRTNL(), CT: newCTNetlink(), Announce: NewAnnouncer(), Opt: opt, UsageTTL: 3 * time.Second}, nil
}

func (l *Linux) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Facts gathers the host properties rendering needs.
func (l *Linux) Facts(ctx context.Context) (Facts, error) {
	links, err := l.NL.Links(ctx)
	if err != nil {
		return Facts{}, err
	}
	f := Facts{Links: links}
	if d, err := l.NL.DefaultDev(ctx, 4); err == nil {
		f.DefaultDev4 = d
	}
	if d, err := l.NL.DefaultDev(ctx, 6); err == nil {
		f.DefaultDev6 = d
	}
	return f, nil
}

// Current lists the agent-owned routes, rules and proxy entries.
func (l *Linux) Current(ctx context.Context) (Current, error) {
	var c Current
	for _, fam := range []int{4, 6} {
		o, err := l.NL.Owned(ctx, fam)
		if err != nil {
			return c, err
		}
		c.Routes = append(c.Routes, o.Routes...)
		c.Rules = append(c.Rules, o.Rules...)
		c.Proxies = append(c.Proxies, o.Proxies...)
	}
	return c, nil
}

// benignDeleteErr reports nft errors meaning "already gone".
func benignDeleteErr(err error) bool {
	s := err.Error()
	for _, m := range []string{"No such file", "No such process", "Cannot find device", "does not exist", "No such device"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func (l *Linux) run(ctx context.Context, ops []Op, tolerant bool) error {
	var errs []error
	for _, op := range ops {
		if err := l.NL.Do(ctx, op); err != nil {
			if tolerant && l.NL.IsNotFound(err) {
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
	canon, err := l.Sys.RunScratch(ctx,
		ScratchCmd{Stdin: script, Args: []string{"nft", "-f", "-"}},
		ScratchCmd{Args: []string{"nft", "-s", "list", "table", NFTFamily, NFTTable}})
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
// (egressIP, port / echo id in r). One (kernel-filtered) dump per egress IP is
// cached briefly so that the per-block calls of one sync share it.
func (l *Linux) Usage(ctx context.Context, egressIP netip.Addr, r PortRange) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	egressIP = egressIP.Unmap()
	now := l.now()
	if l.ctCache == nil {
		l.ctCache = map[netip.Addr]ctCacheEntry{}
	}
	c, ok := l.ctCache[egressIP]
	if !ok || now.Sub(c.at) > l.UsageTTL {
		ports, err := usagePorts(ctx, l.CT, egressIP, &l.ctLogOnce)
		if err != nil {
			return 0, err
		}
		c = ctCacheEntry{at: now, ports: ports}
		l.ctCache[egressIP] = c
	}
	return countPorts(c.ports, r), nil
}

// Cleanup implements Dataplane: removes the nft table, every route / rule /
// proxy entry with protocol RouteProto and every berth-* device. Sysctls are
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
