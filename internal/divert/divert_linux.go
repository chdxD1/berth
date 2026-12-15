// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package divert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chdxD1/berth/internal/dataplane"
)

// DefaultPinRoot is where the program, its maps and the tcx links are pinned.
const DefaultPinRoot = "/sys/fs/bpf/berth"

// Layout under the pin root. Maps live in a versioned directory: a release
// that changes a map's layout uses a new directory, fills it, and then
// replaces the program inside the existing links (atomic, no gap).
const (
	mapsDir  = "maps-v1"
	linksDir = "links"
	progPin  = "prog"
	tmpSufx  = ":new" // bpffs rejects dots, device names cannot contain colons
)

// Config configures the divert.
type Config struct {
	// PinRoot is the bpffs directory of the pins (default DefaultPinRoot).
	PinRoot string
	// Devices to attach to. Empty: the devices of the default routes (IPv4
	// and IPv6), re-evaluated on every sync.
	Devices []string
	// Helper is the helper device (default dataplane.DivertDev).
	Helper string
	// Mark is the skb mark of diverted packets (default DefaultMark).
	Mark uint32
	// ReturnMark is the skb mark of packets handed on after the second pass
	// (berth's --snat-mark: 0 for Cilium, 0x03000000 for Calico eBPF).
	ReturnMark uint32
	// AheadOf are glob patterns of program names (the CNI's datapath
	// programs) the divert program must run before (default DefaultAheadOf).
	// Other programs (observers such as OBI/Beyla, which attach at the head
	// and pass every packet on) may be in front of it.
	AheadOf []string
	// Registerer receives the metrics (nil: not registered).
	Registerer prometheus.Registerer
}

// DefaultAheadOf matches the tcx programs of Cilium and Calico.
var DefaultAheadOf = []string{"cil_*", "cali_*"}

// Divert is the loaded program with its maps. It implements
// dataplane.Diverter. Methods must not be called concurrently with each
// other (the dataplane serializes them), except Collect.
type Divert struct {
	cfg  Config
	prog *ebpf.Program
	tag  string
	objs struct {
		Cfg    *ebpf.Map `ebpf:"cfg"`
		Pods4  *ebpf.Map `ebpf:"pods4"`
		Pods6  *ebpf.Map `ebpf:"pods6"`
		Dst4   *ebpf.Map `ebpf:"dst4"`
		Dst6   *ebpf.Map `ebpf:"dst6"`
		Groups *ebpf.Map `ebpf:"groups"`
		Stats  *ebpf.Map `ebpf:"stats"`
	}
	progPinned bool // the pinned program is ours
	// spec and opts load another instance of the program (a tcx chain
	// cannot hold the same program twice, see ensureLink)
	spec *ebpf.CollectionSpec
	opts *ebpf.CollectionOptions

	mu        sync.Mutex // stats map reads (Collect) vs Close
	reattach  *prometheus.CounterVec
	statsDesc map[int]*prometheus.Desc
	famDiv    *prometheus.Desc
}

// Supported reports why the kernel cannot run the divert (nil: it can):
// tcx (Linux >= 6.6) and BPF_PROG_QUERY on tcx attach points are needed.
func Supported() error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	rel := unix.ByteSliceToString(u.Release[:])
	if maj, min, ok := kernelVersion(rel); ok && (maj < 6 || maj == 6 && min < 6) {
		return fmt.Errorf("kernel %s has no tcx (Linux >= 6.6 is required)", rel)
	}
	// read-only probe: query the tcx egress chain of the loopback device
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return fmt.Errorf("probing tcx: %w", err)
	}
	if _, err := link.QueryPrograms(link.QueryOptions{Target: lo.Index, Attach: ebpf.AttachTCXEgress}); err != nil {
		return fmt.Errorf("kernel %s cannot query tcx programs (Linux >= 6.6 is required): %w", rel, err)
	}
	return nil
}

func kernelVersion(rel string) (int, int, bool) {
	f := strings.FieldsFunc(rel, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	if len(f) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(f[0])
	min, err2 := strconv.Atoi(f[1])
	return maj, min, err1 == nil && err2 == nil
}

func (c *Config) defaults() {
	if c.PinRoot == "" {
		c.PinRoot = DefaultPinRoot
	}
	if c.Helper == "" {
		c.Helper = dataplane.DivertDev
	}
	if c.Mark == 0 {
		c.Mark = DefaultMark
	}
}

// New checks the kernel, loads the program and opens (or creates) the pinned
// maps. Existing links are not touched until the first Sync. Any error means
// the divert cannot work on this node.
func New(cfg Config) (*Divert, error) {
	cfg.defaults()
	if err := Supported(); err != nil {
		return nil, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(filepath.Dir(cfg.PinRoot), &st); err != nil {
		return nil, fmt.Errorf("%s: %w (mount the host's bpffs there)", filepath.Dir(cfg.PinRoot), err)
	}
	if st.Type != unix.BPF_FS_MAGIC {
		return nil, fmt.Errorf("%s is not a bpf filesystem (mount the host's /sys/fs/bpf there; pins must survive agent restarts)", filepath.Dir(cfg.PinRoot))
	}
	for _, d := range []string{cfg.PinRoot, filepath.Join(cfg.PinRoot, mapsDir), filepath.Join(cfg.PinRoot, linksDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	_ = rlimit.RemoveMemlock() // kernels before 5.11 account BPF memory to RLIMIT_MEMLOCK
	spec, err := LoadSpec()
	if err != nil {
		return nil, err
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinByName
	}
	d := &Divert{cfg: cfg}
	var objs struct {
		Prog *ebpf.Program `ebpf:"berth_divert"`
	}
	opts := &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: filepath.Join(cfg.PinRoot, mapsDir)}}
	if err := spec.LoadAndAssign(&d.objs, opts); err != nil {
		if errors.Is(err, ebpf.ErrMapIncompatible) {
			return nil, fmt.Errorf("pinned maps under %s do not match this program (run `berth cleanup` on the node): %w", cfg.PinRoot, err)
		}
		return nil, fmt.Errorf("loading the BPF maps: %w", err)
	}
	if err := spec.LoadAndAssign(&objs, opts); err != nil {
		d.closeMaps()
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("the kernel rejected the BPF program: %+v", ve)
		}
		return nil, fmt.Errorf("loading the BPF program: %w", err)
	}
	d.prog = objs.Prog
	d.spec, d.opts = spec, opts
	info, err := d.prog.Info()
	if err != nil {
		d.Close()
		return nil, err
	}
	d.tag = info.Tag
	d.initMetrics()
	if cfg.Registerer != nil {
		if err := cfg.Registerer.Register(d); err != nil {
			d.Close()
			return nil, err
		}
	}
	return d, nil
}

func (d *Divert) closeMaps() {
	for _, m := range []*ebpf.Map{d.objs.Cfg, d.objs.Pods4, d.objs.Pods6, d.objs.Dst4, d.objs.Dst6, d.objs.Groups, d.objs.Stats} {
		if m != nil {
			m.Close()
		}
	}
}

// Close releases the file descriptors. Pinned objects stay (traffic keeps
// being diverted with the last map content).
func (d *Divert) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.prog != nil {
		d.prog.Close()
	}
	d.closeMaps()
}

// Sync implements dataplane.Diverter.
func (d *Divert) Sync(ctx context.Context, m dataplane.DivertModel, defaultDevs []string) error {
	logger := log.FromContext(ctx).WithName("divert")
	var errs []error
	if err := d.syncCfg(); err != nil {
		errs = append(errs, err)
	}
	if err := d.syncMaps(ctx, m); err != nil {
		errs = append(errs, err)
	}
	if err := checkRPFilter(); err != nil {
		errs = append(errs, err)
	}
	devs := d.cfg.Devices
	if len(devs) == 0 {
		devs = defaultDevs
	}
	for _, dev := range devs {
		if err := d.ensureLink(ctx, dev); err != nil {
			errs = append(errs, fmt.Errorf("device %s: %w", dev, err))
		}
	}
	if len(devs) == 0 {
		logger.Info("no divert device (no default route and no --bpf-divert-devices); existing attachments kept")
	} else if err := d.detachOthers(ctx, devs); err != nil {
		errs = append(errs, err)
	}
	if !d.progPinned {
		if err := d.pinProg(); err != nil {
			errs = append(errs, err)
		} else {
			d.progPinned = true
		}
	}
	return errors.Join(errs...)
}

// rpFilterPath is conf.all.rp_filter (a variable for tests).
var rpFilterPath = "/proc/sys/net/ipv4/conf/all/rp_filter"

// checkRPFilter: diverted IPv4 packets enter the stack on the helper, which
// has no IPv4 address; the kernel drops them unless reverse-path filtering
// is off for it, i.e. conf.all.rp_filter is 0 as well (the agent sets the
// device's value; Cilium and kind set conf.all to 0).
func checkRPFilter() error {
	b, err := os.ReadFile(rpFilterPath)
	if err != nil {
		return nil // no IPv4
	}
	if v := strings.TrimSpace(string(b)); v != "0" {
		return fmt.Errorf("net.ipv4.conf.all.rp_filter is %s: diverted IPv4 packets would be dropped on the helper device (it must be 0, see docs/cilium-ebpf.md)", v)
	}
	return nil
}

// syncCfg writes the helper's ifindex and MAC and the marks.
func (d *Divert) syncCfg() error {
	want := cfgValue{Mark: d.cfg.Mark, ReturnMark: d.cfg.ReturnMark}
	var herr error
	if h, err := net.InterfaceByName(d.cfg.Helper); err == nil && len(h.HardwareAddr) == 6 {
		want.HelperIfindex = uint32(h.Index)
		copy(want.HelperMAC[:], h.HardwareAddr)
	} else {
		// fail-closed destinations are dropped until the helper exists
		herr = fmt.Errorf("helper device %s: %v", d.cfg.Helper, err)
	}
	var have cfgValue
	if err := d.objs.Cfg.Lookup(uint32(0), &have); err != nil || have != want {
		if err := d.objs.Cfg.Put(uint32(0), want); err != nil {
			return errors.Join(herr, fmt.Errorf("writing cfg: %w", err))
		}
	}
	return herr
}

// syncMaps brings the pod and destination maps in line with m.
//
// Order (every packet sees the old or the new decision, never a mix that is
// neither): new group ids are recorded first; then destination entries are
// upserted (a pod is never pointed at a group whose entries are not
// complete; for one address the longest match moves from an old to a new
// entry once), then pod entries (each pod switches groups in one write),
// then stale pod entries and stale destination entries are deleted, and
// finally ids no group uses any more.
func (d *Divert) syncMaps(ctx context.Context, m dataplane.DivertModel) error {
	existing := map[groupHash]uint32{}
	var k groupHash
	var v uint32
	it := d.objs.Groups.Iterate()
	for it.Next(&k, &v) {
		existing[k] = v
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("reading groups: %w", err)
	}
	keys := groupKeys(m)
	ids := assignIDs(keys, existing)
	for _, key := range keys {
		if _, ok := existing[key]; !ok {
			if err := d.objs.Groups.Put(key, ids[key]); err != nil {
				return fmt.Errorf("recording group id: %w", err)
			}
		}
	}
	want := desiredEntries(m, ids)
	have, err := d.readEntries()
	if err != nil {
		return err
	}
	var n struct{ add, del int }
	if err := upsert(d.objs.Dst4, want.dst4, have.dst4, &n.add); err != nil {
		return fmt.Errorf("dst4: %w", err)
	}
	if err := upsert(d.objs.Dst6, want.dst6, have.dst6, &n.add); err != nil {
		return fmt.Errorf("dst6: %w", err)
	}
	if err := upsert(d.objs.Pods4, want.pods4, have.pods4, &n.add); err != nil {
		return fmt.Errorf("pods4: %w", err)
	}
	if err := upsert(d.objs.Pods6, want.pods6, have.pods6, &n.add); err != nil {
		return fmt.Errorf("pods6: %w", err)
	}
	if err := prune(d.objs.Pods4, want.pods4, have.pods4, &n.del); err != nil {
		return fmt.Errorf("pods4: %w", err)
	}
	if err := prune(d.objs.Pods6, want.pods6, have.pods6, &n.del); err != nil {
		return fmt.Errorf("pods6: %w", err)
	}
	if err := prune(d.objs.Dst4, want.dst4, have.dst4, &n.del); err != nil {
		return fmt.Errorf("dst4: %w", err)
	}
	if err := prune(d.objs.Dst6, want.dst6, have.dst6, &n.del); err != nil {
		return fmt.Errorf("dst6: %w", err)
	}
	for key := range existing {
		if _, ok := ids[key]; !ok {
			if err := d.objs.Groups.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("deleting group id: %w", err)
			}
		}
	}
	if n.add+n.del > 0 {
		log.FromContext(ctx).WithName("divert").Info("divert maps updated", "groups", len(m.Groups),
			"pods", len(want.pods4)+len(want.pods6), "prefixes", len(want.dst4)+len(want.dst6), "written", n.add, "deleted", n.del)
	}
	return nil
}

func (d *Divert) readEntries() (entries, error) {
	e := newEntries()
	if err := readAll(d.objs.Pods4, e.pods4); err != nil {
		return e, fmt.Errorf("reading pods4: %w", err)
	}
	if err := readAll(d.objs.Pods6, e.pods6); err != nil {
		return e, fmt.Errorf("reading pods6: %w", err)
	}
	if err := readAll(d.objs.Dst4, e.dst4); err != nil {
		return e, fmt.Errorf("reading dst4: %w", err)
	}
	if err := readAll(d.objs.Dst6, e.dst6); err != nil {
		return e, fmt.Errorf("reading dst6: %w", err)
	}
	return e, nil
}

func readAll[K comparable](m *ebpf.Map, out map[K]uint32) error {
	var k K
	var v uint32
	it := m.Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	return it.Err()
}

func upsert[K comparable](m *ebpf.Map, want, have map[K]uint32, n *int) error {
	for k, v := range want {
		if hv, ok := have[k]; ok && hv == v {
			continue
		}
		if err := m.Update(k, v, ebpf.UpdateAny); err != nil {
			return err
		}
		*n++
	}
	return nil
}

func prune[K comparable](m *ebpf.Map, want, have map[K]uint32, n *int) error {
	for k := range have {
		if _, ok := want[k]; ok {
			continue
		}
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		*n++
	}
	return nil
}

func (d *Divert) linkPin(dev string) string { return filepath.Join(d.cfg.PinRoot, linksDir, dev) }

// ensureLink makes our program run before the CNI's programs (cfg.AheadOf)
// in dev's tcx egress chain: re-uses the pinned link (replacing the program
// inside it when it is not this binary's, which keeps its position and has
// no gap), and attaches a new link when there is none, it belongs to another
// device (re-created with the same name), or a CNI program got in front of
// it. The new link goes directly before the first CNI program (at the head
// when there is none): programs in front of that one, such as OBI/Beyla's
// flow parsers, keep their place, so nobody competes for the head.
func (d *Divert) ensureLink(ctx context.Context, dev string) error {
	logger := log.FromContext(ctx).WithName("divert")
	ifc, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	pin := d.linkPin(dev)
	var old link.Link
	reason := ""
	if l, err := link.LoadPinnedLink(pin, nil); err == nil {
		info, ierr := l.Info()
		switch {
		case ierr != nil || info.Type != link.TCXType || info.TCX() == nil:
			reason = "link_lost"
		case int(info.TCX().Ifindex) != ifc.Index:
			reason = "device_changed"
		}
		if reason == "" {
			if err := d.updateProgram(ctx, l, info, dev); err != nil {
				l.Close()
				return err
			}
			_, behind, err := d.chainPos(ifc.Index, info.ID)
			if err != nil {
				l.Close()
				return err
			}
			if behind == "" {
				return l.Close() // closing our fd: the pin keeps it attached
			}
			reason = "not_ahead"
			logger.Info("a CNI program runs before the divert program", "device", dev, "program", behind)
		}
		old = l
	} else if !errors.Is(err, os.ErrNotExist) {
		reason = "link_lost"
	}
	prog := d.prog
	if old != nil {
		// the old link stays attached until the new one is pinned, and a
		// tcx chain cannot hold the same program twice: attach a second
		// instance of it (same code, same pinned maps)
		var objs struct {
			Prog *ebpf.Program `ebpf:"berth_divert"`
		}
		if err := d.spec.LoadAndAssign(&objs, d.opts); err != nil {
			old.Close()
			return fmt.Errorf("loading another instance of the program: %w", err)
		}
		defer objs.Prog.Close() // the link keeps it
		prog = objs.Prog
	}
	anchor, where := link.Head(), "at the head of the tcx egress chain"
	cni, _, err := d.chainPos(ifc.Index, 0)
	if err != nil {
		if old != nil {
			old.Close()
		}
		return err
	}
	if cni != 0 {
		anchor, where = link.BeforeProgramByID(cni), "before the CNI's program in the tcx egress chain"
	}
	nl, err := link.AttachTCX(link.TCXOptions{Program: prog, Attach: ebpf.AttachTCXEgress, Interface: ifc.Index, Anchor: anchor})
	if err != nil {
		if old != nil {
			old.Close()
		}
		return fmt.Errorf("attaching %s: %w", where, err)
	}
	// replace the pin atomically (rename over it); only then let the old
	// link go: there is always at least one attached instance
	tmp := pin + tmpSufx
	_ = os.Remove(tmp)
	if err := nl.Pin(tmp); err != nil {
		nl.Close()
		if old != nil {
			old.Close()
		}
		return fmt.Errorf("pinning the link: %w", err)
	}
	if err := os.Rename(tmp, pin); err != nil {
		_ = nl.Unpin()
		nl.Close()
		if old != nil {
			old.Close()
		}
		return fmt.Errorf("pinning the link: %w", err)
	}
	nl.Close()
	if old != nil {
		old.Close() // its pin was replaced: this detaches it
	}
	if reason == "" {
		logger.Info("attached the divert program "+where, "device", dev)
		d.reattach.WithLabelValues(dev, "not_ahead") // export the series from 0
		return nil
	}
	d.reattach.WithLabelValues(dev, reason).Inc()
	logger.Error(nil, "divert program re-attached "+where, "device", dev, "reason", reason)
	return nil
}

// updateProgram replaces the program inside l when it is not ours (agent
// upgrade): link update is atomic and keeps the position.
func (d *Divert) updateProgram(ctx context.Context, l link.Link, info *link.Info, dev string) error {
	p, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return fmt.Errorf("inspecting the attached program: %w", err)
	}
	defer p.Close()
	pi, err := p.Info()
	if err != nil {
		return fmt.Errorf("inspecting the attached program: %w", err)
	}
	if pi.Tag == d.tag {
		return nil
	}
	if err := l.Update(d.prog); err != nil {
		return fmt.Errorf("replacing the attached program: %w", err)
	}
	log.FromContext(ctx).WithName("divert").Info("replaced the divert program in place", "device", dev, "oldTag", pi.Tag, "newTag", d.tag)
	return nil
}

// chainPos inspects the tcx egress chain of ifindex: cni is the first
// program whose name matches cfg.AheadOf (0: none), behind the name of such a
// program that runs before the link ours ("": none, or ours is not in the
// chain).
func (d *Divert) chainPos(ifindex int, ours link.ID) (cni ebpf.ProgramID, behind string, err error) {
	r, err := link.QueryPrograms(link.QueryOptions{Target: ifindex, Attach: ebpf.AttachTCXEgress})
	if err != nil {
		return 0, "", fmt.Errorf("querying the tcx egress chain: %w", err)
	}
	var before []string
	found := false
	for _, ap := range r.Programs {
		if id, ok := ap.LinkID(); ok && ours != 0 && id == ours {
			found = true
			continue
		}
		name := progName(ap.ID)
		if !d.aheadOf(name) {
			continue
		}
		if cni == 0 {
			cni = ap.ID
		}
		if !found {
			before = append(before, name)
		}
	}
	if found && len(before) > 0 {
		behind = before[0]
	}
	return cni, behind, nil
}

// progName is the kernel's name of program id ("" when it is gone).
func progName(id ebpf.ProgramID) string {
	p, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return ""
	}
	defer p.Close()
	pi, err := p.Info()
	if err != nil {
		return ""
	}
	return pi.Name
}

func (d *Divert) aheadOf(name string) bool {
	pats := d.cfg.AheadOf
	if pats == nil {
		pats = DefaultAheadOf
	}
	for _, pat := range pats {
		if ok, _ := filepath.Match(pat, name); ok && name != "" {
			return true
		}
	}
	return false
}

// detachOthers detaches our links from devices that are not in devs, and
// removes leftovers of an interrupted re-attach.
func (d *Divert) detachOthers(ctx context.Context, devs []string) error {
	dir := filepath.Join(d.cfg.PinRoot, linksDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, tmpSufx) && slices.Contains(devs, name) {
			continue
		}
		if err := unpinLink(filepath.Join(dir, name)); err != nil {
			errs = append(errs, err)
			continue
		}
		log.FromContext(ctx).WithName("divert").Info("detached the divert program", "pin", name)
	}
	return errors.Join(errs...)
}

func unpinLink(pin string) error {
	l, err := link.LoadPinnedLink(pin, nil)
	if err != nil {
		// not a link (or already gone): remove the file
		if rerr := os.Remove(pin); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return errors.Join(err, rerr)
		}
		return nil
	}
	defer l.Close()
	if err := l.Unpin(); err != nil {
		return err
	}
	return nil
}

// pinProg pins the program this binary loaded (replacing the pin of a
// previous version), so that `bpftool prog show pinned` finds it.
func (d *Divert) pinProg() error {
	pin := filepath.Join(d.cfg.PinRoot, progPin)
	if p, err := ebpf.LoadPinnedProgram(pin, nil); err == nil {
		pi, ierr := p.Info()
		p.Close()
		if ierr == nil && pi.Tag == d.tag {
			return nil
		}
	}
	tmp := pin + tmpSufx
	_ = os.Remove(tmp)
	if err := d.prog.Pin(tmp); err != nil {
		return fmt.Errorf("pinning the program: %w", err)
	}
	if err := os.Rename(tmp, pin); err != nil {
		_ = d.prog.Unpin()
		return fmt.Errorf("pinning the program: %w", err)
	}
	return nil
}

// Cleanup implements dataplane.Diverter: detaches every link and removes
// the pins.
func (d *Divert) Cleanup(context.Context) error {
	_, err := Remove(d.cfg.PinRoot)
	return err
}

// Remove detaches every divert link pinned under pinRoot and removes the
// pinned program and maps. It loads no BPF program. It reports whether
// anything was there.
func Remove(pinRoot string) (bool, error) {
	if pinRoot == "" {
		pinRoot = DefaultPinRoot
	}
	if _, err := os.Stat(pinRoot); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var errs []error
	dir := filepath.Join(pinRoot, linksDir)
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if err := unpinLink(filepath.Join(dir, e.Name())); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := os.RemoveAll(pinRoot); err != nil {
		errs = append(errs, err)
	}
	return true, errors.Join(errs...)
}

// ---------------------------------------------------------------- metrics

func (d *Divert) initMetrics() {
	d.reattach = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_divert_reattachments_total",
		Help: "Times the agent attached the divert program again in a device's tcx egress chain: not_ahead (a CNI program had got in front of it), device_changed (the device was re-created), link_lost (the pinned link was unusable).",
	}, []string{"device", "reason"})
	d.famDiv = prometheus.NewDesc("berth_divert_diverted_packets_total",
		"Packets of selected pods to translated destinations that the divert program sent through the host stack, per family (from the program's per-CPU counters; they survive agent restarts).", []string{"family"}, nil)
	d.statsDesc = map[int]*prometheus.Desc{
		stReturn: prometheus.NewDesc("berth_divert_returned_packets_total",
			"Diverted packets that came back from the host stack and were handed to the next program (normally with the egress IP as source).", nil, nil),
		stLeakDrop: prometheus.NewDesc("berth_divert_leak_drops_total",
			"Diverted packets that came back from the host stack still carrying a selected pod's source for a fail-closed destination (onUnavailable Drop/Hold) and were dropped instead of leaving untranslated.", nil, nil),
		stNoHelper: prometheus.NewDesc("berth_divert_no_helper_drops_total",
			"Packets to fail-closed destinations dropped because they could not be diverted (helper device missing).", nil, nil),
		stNotTranslated: prometheus.NewDesc("berth_divert_not_translated_packets_total",
			"Packets of selected pods to destinations their egresses do not translate, left on the CNI's path.", nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (d *Divert) Describe(ch chan<- *prometheus.Desc) {
	d.reattach.Describe(ch)
	ch <- d.famDiv
	for _, ds := range d.statsDesc {
		ch <- ds
	}
}

// Collect implements prometheus.Collector.
func (d *Divert) Collect(ch chan<- prometheus.Metric) {
	d.reattach.Collect(ch)
	st, err := d.Stats()
	if err != nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(d.famDiv, prometheus.CounterValue, float64(st[stDivert4]), "IPv4")
	ch <- prometheus.MustNewConstMetric(d.famDiv, prometheus.CounterValue, float64(st[stDivert6]), "IPv6")
	for i, ds := range d.statsDesc {
		ch <- prometheus.MustNewConstMetric(ds, prometheus.CounterValue, float64(st[i]))
	}
}

// Stats returns the program's counters summed over CPUs (index: st*).
func (d *Divert) Stats() ([stMax]uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out [stMax]uint64
	for i := 0; i < stMax; i++ {
		var per []uint64
		if err := d.objs.Stats.Lookup(uint32(i), &per); err != nil {
			return out, err
		}
		for _, v := range per {
			out[i] += v
		}
	}
	return out, nil
}
