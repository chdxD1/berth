// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// The Linux dataplane: a thin execution layer around the pure Render /
// MakePlan / planNFT functions. The nftables table is read and updated over
// nfnetlink (NFT, one atomic batch per update), devices, routes, rules and
// neighbour entries are programmed over rtnetlink (Netlink), conntrack
// is read and cleaned over ctnetlink (Conntrack), sysctls are written under
// /proc/sys. No external binary is executed. All host access goes through
// these interfaces so tests can fake it.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// System is the sysctl access of the Linux dataplane.
type System interface {
	ReadSysctl(path string) (string, error)
	WriteSysctl(path, value string) error
}

// NFT is the nftables access of the Linux dataplane: the agent's table read
// back into the model, and updates applied as one transaction.
type NFT interface {
	// Read returns the live table (nil if it does not exist).
	Read(ctx context.Context) (*nftTable, error)
	// Apply applies ops (from planNFT) in one netlink batch.
	Apply(ctx context.Context, ops []nftOp) error
	// Counters returns the packet counts of the table's named counters.
	Counters(ctx context.Context) (map[string]uint64, error)
}

// Diverter programs the tcx divert (--bpf-divert, internal/divert): a BPF
// program on the uplinks that sends selected pods' packets through the host
// stack when the CNI's eBPF datapath would bypass netfilter.
type Diverter interface {
	// Sync makes the BPF maps hold m and the program run first in the tcx
	// egress chain of every divert device. defaultDevs are the devices of the
	// default routes (used unless the diverter has an explicit device list).
	// It is called after the nftables table was updated (see Apply).
	Sync(ctx context.Context, m DivertModel, defaultDevs []string) error
	// Cleanup detaches the program and removes its pins.
	Cleanup(ctx context.Context) error
}

// Announcer tells neighbours that this node now answers for ip on dev
// (gratuitous ARP / unsolicited neighbour advertisement).
type Announcer interface {
	Announce(ctx context.Context, dev string, ip netip.Addr)
}

// HostSystem is the real System.
type HostSystem struct{ ProcSys string } // default /proc/sys

func (e HostSystem) path(p string) string {
	root := e.ProcSys
	if root == "" {
		root = "/proc/sys"
	}
	return filepath.Join(root, filepath.FromSlash(p))
}

// ReadSysctl implements System.
func (e HostSystem) ReadSysctl(p string) (string, error) {
	b, err := os.ReadFile(e.path(p))
	return strings.TrimSpace(string(b)), err
}

// WriteSysctl implements System.
func (e HostSystem) WriteSysctl(p, v string) error { return os.WriteFile(e.path(p), []byte(v), 0o644) }

// Linux implements Dataplane on a Linux host (agent runs with hostNetwork and
// CAP_NET_ADMIN / privileged).
type Linux struct {
	Sys      System
	NFT      NFT
	NL       Netlink
	CT       Conntrack
	Announce Announcer
	// Divert is the tcx divert (nil: off; Opt.Divert must be set with it).
	Divert Diverter
	Opt    Options
	// UsageTTL bounds how long one conntrack dump per egress IP is reused.
	UsageTTL time.Duration
	Now      func() time.Time

	mu        sync.Mutex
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
	return &Linux{Sys: HostSystem{}, NFT: newNFTNetlink(), NL: newRTNL(), CT: newCTNetlink(), Announce: NewAnnouncer(), Opt: opt, UsageTTL: 3 * time.Second}, nil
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
		c.Neighs = append(c.Neighs, o.Neighs...)
	}
	return c, nil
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

// syncNFT brings the table in line with want (nil: no table). The live table
// is read back over netlink and compared structurally with the desired
// model; nothing is sent when they are equal (agent restarts and upgrades
// adopt an identical table, whoever created it). Otherwise the difference is
// applied in place as one transaction (planNFT): base chains are kept (so no
// netfilter hook is unregistered and no packet held in nfqueue is dropped),
// counters keep their values.
func (l *Linux) syncNFT(ctx context.Context, want *nftTable) error {
	logger := log.FromContext(ctx).WithName("dataplane")
	live, err := l.NFT.Read(ctx)
	if err != nil {
		return err
	}
	ops := planNFT(want, live)
	if len(ops) == 0 {
		return nil
	}
	if logger.V(1).Enabled() {
		for _, op := range ops {
			logger.V(1).Info("nft", "op", op.String())
		}
	}
	err = l.NFT.Apply(ctx, ops)
	if err == nil {
		logger.Info("nftables updated", "operations", len(ops))
		return nil
	}
	if live == nil || want == nil {
		return err
	}
	// e.g. a hand-edited object the in-place update cannot handle: replace
	// the table atomically (unregisters the hooks, drops held packets)
	logger.Info("in-place nft update failed, replacing the table", "error", err.Error())
	if err2 := l.NFT.Apply(ctx, append([]nftOp{{Kind: opDelTable}}, planNFT(want, nil)...)); err2 != nil {
		return errors.Join(err, err2)
	}
	return nil
}

// Counters returns the packet counts of the table's named counters (empty if
// the table does not exist).
func (l *Linux) Counters(ctx context.Context) (map[string]uint64, error) {
	return l.NFT.Counters(ctx)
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
	if d.SteerBeforeLocal {
		for _, fam := range []int{4, 6} {
			moved, err := l.NL.LocalRuleLast(ctx, fam, ServiceRulePref)
			if err != nil {
				errs = append(errs, err)
			} else if moved {
				logger.Info("moved the local routing rule behind the steering rules", "family", fam, "priority", ServiceRulePref)
			}
		}
	}
	if err := l.syncNFT(ctx, d.Table); err != nil {
		errs = append(errs, err)
	}
	// The divert maps follow the nftables table (docs/cilium-ebpf.md,
	// "Update order"): a destination or pod is diverted only once its SNAT
	// and guard rules exist, and stops being diverted only after they are
	// gone, when the program's fail-closed check covers the gap. They are
	// synced even if the nft update failed: diverting into a stack without
	// the rule drops fail-closed traffic instead of leaking it.
	if l.Divert != nil {
		var devs []string
		for _, dev := range []string{facts.DefaultDev4, facts.DefaultDev6} {
			if dev != "" && !slices.Contains(devs, dev) {
				devs = append(devs, dev)
			}
		}
		if err := l.Divert.Sync(ctx, RenderDivert(s), devs); err != nil {
			errs = append(errs, fmt.Errorf("bpf divert: %w", err))
		}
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
// neighbour entry with protocol RouteProto and every berth-* device. Sysctls are
// left as they are.
func (l *Linux) Cleanup(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	// first: with the program gone, selected pods' traffic takes the CNI's
	// path again before the helper device and the rules disappear
	if l.Divert != nil {
		if err := l.Divert.Cleanup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("bpf divert: %w", err))
		}
	}
	if err := l.syncNFT(ctx, nil); err != nil {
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
