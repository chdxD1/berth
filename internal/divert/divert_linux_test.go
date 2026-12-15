// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package divert

// Root tests against the kernel. They run only with BERTH_BPF_TESTS=1 (as
// root), each in a new network namespace and a new mount namespace with a
// private bpffs, so nothing is attached or pinned on the host:
//
//	go test -c -o /tmp/divert.test ./internal/divert
//	sudo BERTH_BPF_TESTS=1 /tmp/divert.test -test.run BPF -test.v

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/chdxD1/berth/internal/dataplane"
)

// inScratchNamespaces runs f on a locked OS thread in a new network and
// mount namespace with a bpffs mounted on a fresh directory, which it passes
// to f. The thread is discarded afterwards.
func inScratchNamespaces(t *testing.T, f func(bpffs string)) {
	t.Helper()
	if os.Getenv("BERTH_BPF_TESTS") != "1" {
		t.Skip("set BERTH_BPF_TESTS=1 (root) to run BPF tests in scratch namespaces")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	done := make(chan struct{})
	var fatal error
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		if err := unix.Unshare(unix.CLONE_NEWNET | unix.CLONE_NEWNS); err != nil {
			fatal = err
			return
		}
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
			fatal = err
			return
		}
		dir, err := os.MkdirTemp("", "berth-bpffs-")
		if err != nil {
			fatal = err
			return
		}
		if err := unix.Mount("bpffs", dir, "bpf", 0, ""); err != nil {
			fatal = err
			return
		}
		defer func() {
			_ = unix.Unmount(dir, unix.MNT_DETACH)
			_ = os.Remove(dir)
		}()
		// the thread must really be in another network namespace than PID 1
		var self, init unix.Stat_t
		if err := unix.Stat("/proc/thread-self/ns/net", &self); err != nil {
			fatal = err
			return
		}
		if err := unix.Stat("/proc/1/ns/net", &init); err != nil {
			fatal = err
			return
		}
		if self.Ino == init.Ino {
			fatal = errors.New("not in a scratch network namespace")
			return
		}
		// conf.all.rp_filter of the scratch namespace is inherited from the
		// host; the check reads a file with 0 instead (never write sysctls)
		rp := filepath.Join(t.TempDir(), "rp_filter")
		if err := os.WriteFile(rp, []byte("0\n"), 0o644); err != nil {
			fatal = err
			return
		}
		old := rpFilterPath
		rpFilterPath = rp
		defer func() { rpFilterPath = old }()
		f(dir)
	}()
	<-done
	if fatal != nil {
		t.Fatal(fatal)
	}
}

func addDummy(t *testing.T, name string) *net.Interface {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
		t.Fatalf("adding %s: %v", name, err)
	}
	l, _ := netlink.LinkByName(name)
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return ifc
}

func chain(t *testing.T, ifindex int) []link.ID {
	t.Helper()
	r, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ebpf.AttachTCXEgress})
	if err != nil {
		t.Fatal(err)
	}
	var out []link.ID
	for _, p := range r.Programs {
		id, _ := p.LinkID()
		out = append(out, id)
	}
	return out
}

// foreignProg is a stand-in for another party's program (returns TCX_NEXT):
// the CNI's ("cil_to_netdev") or an observer's.
func foreignProg(t *testing.T, name string) *ebpf.Program {
	t.Helper()
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: name, Type: ebpf.SchedCLS, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, -1), asm.Return()}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func testModel() dataplane.DivertModel {
	s := dataplane.Normalize(dataplane.State{Egresses: []dataplane.EgressState{
		{Name: "e", Families: []dataplane.FamilyState{
			{Family: 4, EgressIP: netip.MustParseAddr("192.0.2.1"), LocalPodIPs: ma("10.244.1.5"), ActiveBlocks: []dataplane.PortRange{{Start: 1024, End: 2047}},
				Destinations: mp("0.0.0.0/0"), ExcludedCIDRs: mp("10.244.0.0/16"), OnUnavailable: dataplane.UnavailableDrop},
			{Family: 6, EgressIP: netip.MustParseAddr("2001:db8::1"), LocalPodIPs: ma("fd00:10:244:1::5"), ActiveBlocks: []dataplane.PortRange{{Start: 1024, End: 2047}},
				Destinations: mp("::/0"), ExcludedCIDRs: mp("fd00:10:244::/56"), OnUnavailable: dataplane.UnavailableAllow},
		}},
	}})
	return dataplane.RenderDivert(s)
}

func pkt4(src, dst string) []byte {
	b := make([]byte, 14+20+8)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	b[14] = 0x45
	binary.BigEndian.PutUint16(b[16:], 28)
	b[22], b[23] = 64, 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[26:], s[:])
	copy(b[30:], d[:])
	return b
}

func pkt6(src, dst string) []byte {
	b := make([]byte, 14+40+8)
	binary.BigEndian.PutUint16(b[12:], 0x86dd)
	b[14] = 0x60
	binary.BigEndian.PutUint16(b[18:], 8)
	b[20], b[21] = 17, 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[22:], s[:])
	copy(b[38:], d[:])
	return b
}

const (
	tcxNext     = 0xffffffff // -1
	tcxDrop     = 2
	tcActRedir  = 7
	skbMarkOff  = 8
	skbCtxBytes = 192 // sizeof(struct __sk_buff)
)

// run executes the program on pkt with skb->mark = mark and returns the
// verdict and the mark afterwards.
func run(t *testing.T, p *ebpf.Program, pkt []byte, mark uint32) (uint32, uint32) {
	t.Helper()
	ctx := make([]byte, skbCtxBytes)
	binary.NativeEndian.PutUint32(ctx[skbMarkOff:], mark)
	out := make([]byte, skbCtxBytes)
	ret, err := p.Run(&ebpf.RunOptions{Data: pkt, Context: ctx, ContextOut: out})
	if err != nil {
		t.Fatalf("prog run: %v", err)
	}
	return ret, binary.NativeEndian.Uint32(out[skbMarkOff:])
}

func TestBPFProgramVerdicts(t *testing.T) {
	inScratchNamespaces(t, func(bpffs string) {
		up := addDummy(t, "up0")
		helper := addDummy(t, dataplane.DivertDev)
		d, err := New(Config{PinRoot: filepath.Join(bpffs, "berth"), Devices: []string{"up0"}, ReturnMark: 0x03000000})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if err := d.Sync(context.Background(), testModel(), nil); err != nil {
			t.Fatal(err)
		}
		if c := chain(t, up.Index); len(c) != 1 {
			t.Fatalf("chain %v", c)
		}
		var cfg cfgValue
		if err := d.objs.Cfg.Lookup(uint32(0), &cfg); err != nil || cfg.HelperIfindex != uint32(helper.Index) || cfg.Mark != DefaultMark {
			t.Fatalf("cfg %+v %v", cfg, err)
		}
		cases := []struct {
			name      string
			pkt       []byte
			mark      uint32
			ret, mout uint32
		}{
			{"v4 selected pod to world: diverted", pkt4("10.244.1.5", "198.51.100.1"), 0x0f00, tcActRedir, DefaultMark},
			{"v4 selected pod to excluded pod CIDR: not diverted", pkt4("10.244.1.5", "10.244.2.1"), 0, tcxNext, 0},
			{"v4 unselected pod: not diverted", pkt4("10.244.1.6", "198.51.100.1"), 0, tcxNext, 0},
			{"v4 back from the stack SNATed: return mark", pkt4("192.0.2.1", "198.51.100.1"), DefaultMark, tcxNext, 0x03000000},
			{"v4 back with the snat mark ORed in: recognised", pkt4("192.0.2.1", "198.51.100.1"), DefaultMark | 0x03000000, tcxNext, 0x03000000},
			{"v4 back untranslated, fail-closed (Drop): dropped", pkt4("10.244.1.5", "198.51.100.1"), DefaultMark, tcxDrop, DefaultMark},
			{"v6 selected pod to world: diverted", pkt6("fd00:10:244:1::5", "2001:db8:9::1"), 0, tcActRedir, DefaultMark},
			{"v6 back untranslated, Allow: passed", pkt6("fd00:10:244:1::5", "2001:db8:9::1"), DefaultMark, tcxNext, 0x03000000},
			{"ARP: passed", append(make([]byte, 12), 0x08, 0x06, 0, 1), 0, tcxNext, 0},
		}
		for _, c := range cases {
			ret, mout := run(t, d.prog, c.pkt, c.mark)
			if ret != c.ret || mout != c.mout {
				t.Errorf("%s: verdict %#x mark %#x, want %#x / %#x", c.name, ret, mout, c.ret, c.mout)
			}
		}
		st, err := d.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if st[stDivert4] != 1 || st[stDivert6] != 1 || st[stLeakDrop] != 1 || st[stReturn] != 3 || st[stNotTranslated] != 1 {
			t.Errorf("stats %v", st)
		}
		// no helper: fail-closed traffic is dropped, Allow traffic passes
		if err := d.objs.Cfg.Put(uint32(0), cfgValue{Mark: DefaultMark}); err != nil {
			t.Fatal(err)
		}
		if ret, _ := run(t, d.prog, pkt4("10.244.1.5", "198.51.100.1"), 0); ret != tcxDrop {
			t.Errorf("no helper, fail-closed: %#x", ret)
		}
		if ret, _ := run(t, d.prog, pkt6("fd00:10:244:1::5", "2001:db8:9::1"), 0); ret != tcxNext {
			t.Errorf("no helper, Allow: %#x", ret)
		}
		if st, _ := d.Stats(); st[stNoHelper] != 1 {
			t.Errorf("no-helper drops %d", st[stNoHelper])
		}
	})
}

func TestBPFAttachRestartUpgradeCleanup(t *testing.T) {
	inScratchNamespaces(t, func(bpffs string) {
		up := addDummy(t, "up0")
		up1 := addDummy(t, "up1")
		addDummy(t, dataplane.DivertDev)
		root := filepath.Join(bpffs, "berth")
		ctx := context.Background()
		cfg := Config{PinRoot: root, Devices: []string{"up0"}}

		// a CNI program already there (attached at the tail, like Cilium)
		cni := foreignProg(t, "cil_to_netdev")
		defer cni.Close()
		cl, err := link.AttachTCX(link.TCXOptions{Program: cni, Attach: ebpf.AttachTCXEgress, Interface: up.Index, Anchor: link.Tail()})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		cniInfo, _ := cl.Info()

		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		c := chain(t, up.Index)
		if len(c) != 2 || c[1] != cniInfo.ID {
			t.Fatalf("after first sync: chain %v, CNI link %d", c, cniInfo.ID)
		}
		ours := c[0]
		if n := testutil.ToFloat64(d.reattach.WithLabelValues("up0", "not_ahead")); n != 0 {
			t.Errorf("first attach counted as re-attach")
		}

		// restart: close everything, load again; the link (and its id) and
		// the map content stay, nothing is re-attached
		d.Close()
		if c := chain(t, up.Index); len(c) != 2 || c[0] != ours {
			t.Fatalf("after agent exit: chain %v", c)
		}
		reg := prometheus.NewRegistry()
		d, err = New(Config{PinRoot: root, Devices: []string{"up0"}, Registerer: reg})
		if err != nil {
			t.Fatal(err)
		}
		var g uint32
		if err := d.objs.Pods4.Lookup(netip.MustParseAddr("10.244.1.5").As4(), &g); err != nil {
			t.Fatalf("pod entry lost over the restart: %v", err)
		}
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		if c := chain(t, up.Index); len(c) != 2 || c[0] != ours {
			t.Fatalf("after restart sync: chain %v, want our link %d first", c, ours)
		}

		// upgrade: the pinned link runs another program; the next agent
		// replaces it inside the same link (same id, same position)
		pl, err := link.LoadPinnedLink(filepath.Join(root, linksDir, "up0"), nil)
		if err != nil {
			t.Fatal(err)
		}
		old := foreignProg(t, "berth_old")
		if err := pl.Update(old); err != nil {
			t.Fatal(err)
		}
		pl.Close()
		old.Close()
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		pl, _ = link.LoadPinnedLink(filepath.Join(root, linksDir, "up0"), nil)
		info, _ := pl.Info()
		pl.Close()
		p, _ := ebpf.NewProgramFromID(info.Program)
		pi, _ := p.Info()
		p.Close()
		if info.ID != ours || pi.Tag != d.tag {
			t.Fatalf("after upgrade: link %d (want %d), tag %s (want %s)", info.ID, ours, pi.Tag, d.tag)
		}

		// an observer (OBI/Beyla attach at the head) gets in front: it is
		// left alone, nothing is re-attached
		obs := foreignProg(t, "obi_egress_flow")
		defer obs.Close()
		ol, err := link.AttachTCX(link.TCXOptions{Program: obs, Attach: ebpf.AttachTCXEgress, Interface: up.Index, Anchor: link.Head()})
		if err != nil {
			t.Fatal(err)
		}
		defer ol.Close()
		obsInfo, _ := ol.Info()
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		if c := chain(t, up.Index); len(c) != 3 || c[0] != obsInfo.ID || c[1] != ours || c[2] != cniInfo.ID {
			t.Fatalf("with an observer at the head: chain %v, want [%d %d %d]", c, obsInfo.ID, ours, cniInfo.ID)
		}
		if n := testutil.ToFloat64(d.reattach.WithLabelValues("up0", "not_ahead")); n != 0 {
			t.Errorf("observer at the head caused %v re-attachments", n)
		}

		// a CNI program jumps the queue: re-attached directly before it
		// (behind the observer), counted
		other := foreignProg(t, "cil_from_host")
		defer other.Close()
		intr, err := link.AttachTCX(link.TCXOptions{Program: other, Attach: ebpf.AttachTCXEgress, Interface: up.Index, Anchor: link.Head()})
		if err != nil {
			t.Fatal(err)
		}
		defer intr.Close()
		intrInfo, _ := intr.Info()
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		pl, _ = link.LoadPinnedLink(filepath.Join(root, linksDir, "up0"), nil)
		info, _ = pl.Info()
		pl.Close()
		c = chain(t, up.Index)
		if len(c) != 4 || info.ID == ours || c[0] != info.ID || c[1] != intrInfo.ID || c[2] != obsInfo.ID || c[3] != cniInfo.ID {
			t.Fatalf("after re-attach: chain %v, want [%d(pinned) %d %d %d]", c, info.ID, intrInfo.ID, obsInfo.ID, cniInfo.ID)
		}
		if n := testutil.ToFloat64(d.reattach.WithLabelValues("up0", "not_ahead")); n != 1 {
			t.Errorf("re-attachments %v", n)
		}
		// stable afterwards
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		if n := testutil.ToFloat64(d.reattach.WithLabelValues("up0", "not_ahead")); n != 1 {
			t.Errorf("re-attachments after another sync %v", n)
		}
		if n, err := testutil.GatherAndCount(reg, "berth_divert_reattachments_total", "berth_divert_leak_drops_total", "berth_divert_diverted_packets_total"); err != nil || n < 4 {
			t.Errorf("metrics: %d series, %v", n, err)
		}

		// device list change: attached to up1, detached from up0
		d.cfg.Devices = []string{"up1"}
		if err := d.Sync(ctx, testModel(), nil); err != nil {
			t.Fatal(err)
		}
		if c := chain(t, up.Index); len(c) != 3 {
			t.Errorf("up0 still has our program: %v", c)
		}
		if c := chain(t, up1.Index); len(c) != 1 {
			t.Errorf("up1: %v", c)
		}
		// default-route devices when no list is configured
		d.cfg.Devices = nil
		if err := d.Sync(ctx, testModel(), []string{"up0"}); err != nil {
			t.Fatal(err)
		}
		if c := chain(t, up.Index); len(c) != 4 {
			t.Errorf("up0 (default route device): %v", c)
		}
		d.Close()

		// cleanup: everything detached, pins gone
		if had, err := Remove(root); err != nil || !had {
			t.Fatalf("remove: %v %v", had, err)
		}
		if c := chain(t, up.Index); len(c) != 3 {
			t.Errorf("after cleanup up0: %v", c)
		}
		if c := chain(t, up1.Index); len(c) != 0 {
			t.Errorf("after cleanup up1: %v", c)
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("pins left: %v", err)
		}
	})
}

func TestRPFilterCheck(t *testing.T) {
	old := rpFilterPath
	defer func() { rpFilterPath = old }()
	rpFilterPath = filepath.Join(t.TempDir(), "rp_filter")
	for v, ok := range map[string]bool{"0\n": true, "1\n": false, "2\n": false} {
		if err := os.WriteFile(rpFilterPath, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkRPFilter(); (err == nil) != ok {
			t.Errorf("rp_filter %q: %v", v, err)
		}
	}
}
