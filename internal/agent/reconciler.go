// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package agent implements the per-node agent: it claims port blocks, takes
// part in gateway election and drives the dataplane.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/alloc"
	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/dataplane"
)

// Config holds the agent settings.
type Config struct {
	NodeName  string
	Namespace string // namespace for gateway leases (and of the agent pod)
	// PodName is the agent's own pod, annotated with the Service-mode
	// egresses it steers (egressv1.AnnotationSteering); "" disables it.
	PodName string
	// TunnelFamily selects the InternalIP of this node that other nodes send
	// its return traffic to (the VXLAN underlay): 4 or 6 for the first one of
	// that family, 0 for the first one of any family.
	TunnelFamily    int
	SyncPeriod      time.Duration
	ResyncPeriod    time.Duration // force dataplane Apply at least this often
	GrowThreshold   float64
	ShrinkThreshold float64
	DrainGrace      time.Duration
	MaxClaimTries   int // Create attempts per claim step
	// SteerGrace: announce mode Service, how long a node keeps steering an
	// egress IP after it stopped being eligible (gatewayNodeSelector) or the
	// address stopped being assigned, while the load-balancer implementation
	// withdraws the announcement.
	SteerGrace time.Duration
}

// DefaultConfig returns the documented defaults.
func DefaultConfig() Config {
	return Config{
		SyncPeriod:      10 * time.Second,
		ResyncPeriod:    60 * time.Second,
		GrowThreshold:   0.7,
		ShrinkThreshold: 0.3,
		DrainGrace:      60 * time.Second,
		MaxClaimTries:   8,
		SteerGrace:      10 * time.Second,
	}
}

// Reconciler is the single "sync" reconciler of the agent. Every request,
// whatever its key, performs a full sync of this node.
type Reconciler struct {
	client.Client
	Cfg      Config
	DP       dataplane.Dataplane
	Elector  Elector
	Recorder record.EventRecorder
	Now      func() time.Time // default time.Now
	// Registry holds the pod sandboxes reported by the CNI chain plugin
	// (nil: no CNI integration). Their addresses are used before (and
	// instead of) the pod status.
	Registry *cni.Registry
	// APIReader reads directly from the API server (registry GC).
	APIReader client.Reader
	// OnApplied is called with the state the dataplane holds after every
	// successful sync (held packets are re-evaluated against it).
	OnApplied func(dataplane.State)
	// TriggerFn requests a sync as soon as possible (set by Setup).
	TriggerFn func()

	// M holds the metrics (default: private, unregistered; Setup shares one
	// registered instance with the elector).
	M *nodeMetrics

	ov        *overlay
	last      dataplane.State
	lastValid bool
	lastApply time.Time

	mu        sync.Mutex
	cond      *sync.Cond
	syncedSeq uint64          // registry sequence number the dataplane reflects
	applied   dataplane.State // what the dataplane holds (normalized)
	ipOwner   map[netip.Addr]string
	counters  map[string]uint64
	eventAt   map[string]time.Time
	lastGC    time.Time

	// metrics bookkeeping (Reconcile is not concurrent)
	knownFam    map[famKey]bool      // egress/family pairs with metric series
	knownEgress map[string]bool      // egresses with metric series
	usageOK     map[famKey]time.Time // last successful usage sample
	// lastSteer: announce mode Service, last sync at which the node had to
	// steer the egress/family (SteerGrace)
	lastSteer map[famKey]time.Time
	// reported: the value of AnnotationSteering last written (nil: unknown)
	reported *string
}

// registryGrace: a registered pod that the informer does not know yet is
// trusted (labels from the ADD-time API lookup) for this long.
const registryGrace = 2 * time.Minute

// youngPod: new addresses of pods created within this window get their
// conntrack entries checked for flows that left un-NATed (see flushLeaked).
const youngPod = 2 * time.Minute

func (r *Reconciler) init() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cond == nil {
		r.cond = sync.NewCond(&r.mu)
	}
	if r.ov == nil {
		r.ov = newOverlay()
	}
	if r.M == nil {
		r.M = newNodeMetrics()
	}
}

// Trigger asks for a sync now.
func (r *Reconciler) Trigger() {
	if r.TriggerFn != nil {
		r.TriggerFn()
	}
}

// WaitSynced blocks until a sync that started after registry sequence seq
// has applied the dataplane, and returns the applied state.
func (r *Reconciler) WaitSynced(ctx context.Context, seq uint64) (dataplane.State, error) {
	r.init()
	stop := context.AfterFunc(ctx, func() {
		r.mu.Lock()
		r.cond.Broadcast()
		r.mu.Unlock()
	})
	defer stop()
	r.mu.Lock()
	defer r.mu.Unlock()
	for r.syncedSeq < seq {
		if err := ctx.Err(); err != nil {
			return dataplane.State{}, err
		}
		r.cond.Wait()
	}
	return r.applied, nil
}

// Applied returns the state the dataplane currently holds.
func (r *Reconciler) Applied() dataplane.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.applied
}

// rateOK reports whether an action keyed by key may run now (at most once
// per every), and records it.
func (r *Reconciler) rateOK(key string, now time.Time, every time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eventAt == nil {
		r.eventAt = map[string]time.Time{}
	}
	if t, ok := r.eventAt[key]; ok && now.Sub(t) < every {
		return false
	}
	r.eventAt[key] = now
	return true
}

func (r *Reconciler) markSynced(seq uint64, st dataplane.State) {
	r.mu.Lock()
	if seq > r.syncedSeq {
		r.syncedSeq = seq
	}
	r.applied = st
	r.cond.Broadcast()
	r.mu.Unlock()
}

func (r *Reconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Reconciler) event(obj client.Object, typ, reason, format string, args ...any) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, typ, reason, format, args...)
	}
}

type famKey struct {
	egress string
	fam    egressv1.Family
}

// Reconcile performs one full sync.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	logger := log.FromContext(ctx)
	r.init()
	res := reconcile.Result{RequeueAfter: r.Cfg.SyncPeriod}
	now := r.now()
	var seq uint64
	var regs []cni.Registration
	if r.Registry != nil {
		seq = r.Registry.Seq() // before listing: the sync reflects at least this
		regs = r.Registry.Snapshot()
	}

	// 1. Own node identity.
	var node corev1.Node
	if err := r.Get(ctx, client.ObjectKey{Name: r.Cfg.NodeName}, &node); err != nil {
		if apierrors.IsNotFound(err) {
			logger.Info("own node object not found yet", "node", r.Cfg.NodeName)
			return res, nil
		}
		return res, err
	}
	nodeAddr, ok := nodeTunnelAddr(&node, r.Cfg.TunnelFamily)
	if !ok {
		logger.Info("node has no usable InternalIP for the return tunnel; cannot participate", "node", node.Name, "tunnelFamily", r.Cfg.TunnelFamily)
		r.event(&node, corev1.EventTypeWarning, "NoTunnelAddress", "node has no InternalIP of the tunnel address family (--tunnel-family); not participating in berth")
		r.Elector.Sync(ctx, nil)
		return res, nil
	}

	var egresses egressv1.EgressNATList
	var nsList corev1.NamespaceList
	var podList corev1.PodList
	var blockList egressv1.PortBlockList
	var nodeList corev1.NodeList
	for _, l := range []client.ObjectList{&egresses, &nsList, &podList, &blockList, &nodeList} {
		if err := r.List(ctx, l); err != nil {
			return res, err
		}
	}
	nodeIPs := nodeInternalPrefixes(nodeList.Items)
	nsLabels := map[string]map[string]string{}
	for _, ns := range nsList.Items {
		nsLabels[ns.Name] = ns.Labels
	}
	local := localPods(podList.Items, node.Name, cni.ByUID(regs), nsLabels, now)
	r.gcRegistry(ctx, podList.Items, regs, now)
	blocks := r.ov.apply(blockList.Items, now)
	sort.Slice(egresses.Items, func(i, j int) bool { return egresses.Items[i].Name < egresses.Items[j].Name })

	// Gateway election participation.
	var wanted []string
	eligible := map[string]bool{}
	for i := range egresses.Items {
		e := &egresses.Items[i]
		if e.DeletionTimestamp != nil || e.Spec.Validate() != nil {
			continue
		}
		if labels.SelectorFromSet(e.Spec.GatewayNodeSelector).Matches(labels.Set(node.Labels)) && node.DeletionTimestamp == nil {
			eligible[e.Name] = true
			// announce mode Service: no election, every eligible node steers
			if e.Spec.EffectiveAnnounceMode() == egressv1.AnnounceBuiltin {
				wanted = append(wanted, e.Name)
			}
		}
	}
	r.Elector.Sync(ctx, wanted)
	var svcEligible []string
	for i := range egresses.Items {
		e := &egresses.Items[i]
		if eligible[e.Name] && e.Spec.EffectiveAnnounceMode() == egressv1.AnnounceService {
			svcEligible = append(svcEligible, e.Name)
		}
	}

	st := dataplane.State{NodeName: node.Name}
	var errs []error
	byName := map[string]*egressv1.EgressNAT{}
	snap := nodeSnap{grow: r.Cfg.GrowThreshold, shrink: r.Cfg.ShrinkThreshold, gateway: map[string]bool{}}
	for i := range egresses.Items {
		e := &egresses.Items[i]
		if e.DeletionTimestamp != nil {
			continue
		}
		if err := e.Spec.Validate(); err != nil {
			logger.Info("skipping invalid EgressNAT", "egressnat", e.Name, "reason", err.Error())
			continue
		}
		byName[e.Name] = e
		// API write errors (claim, drain, status) do not stop the sync: the
		// dataplane is still applied with what is known, so newly registered
		// pods are covered by the onUnavailable rules (the error is returned
		// afterwards and the sync retried).
		es, retry, err := r.syncEgress(ctx, e, &node, nodeAddr, local, nsLabels, blocks, eligible[e.Name], nodeIPs, now, &snap)
		if err != nil {
			errs = append(errs, fmt.Errorf("egressnat %s: %w", e.Name, err))
			retry = true
		}
		if retry {
			res.RequeueAfter = time.Second
		}
		if es != nil {
			st.Egresses = append(st.Egresses, *es)
		}
	}

	r.publishMetrics(snap, byName)
	for k := range r.lastSteer {
		if byName[k.egress] == nil {
			delete(r.lastSteer, k)
		}
	}

	// 5. Dataplane.
	st = dataplane.Normalize(st)
	// the guard counters are observed even if the Apply below fails
	defer r.observeCounters(ctx, st, byName, now)
	if !r.lastValid || !dataplane.Equal(r.last, st) || now.Sub(r.lastApply) >= r.Cfg.ResyncPeriod {
		started := time.Now()
		err := r.DP.Apply(ctx, st)
		r.M.applyDuration.Observe(time.Since(started).Seconds())
		if err != nil {
			r.M.applyErrors.Inc()
			return res, errors.Join(append(errs, fmt.Errorf("dataplane apply: %w", err))...)
		}
		r.M.applyLastOK.Set(unixSeconds(now))
		prev, prevValid := r.last, r.lastValid
		r.last, r.lastValid, r.lastApply = st, true, now
		logger.V(1).Info("dataplane applied", "egresses", len(st.Egresses))
		r.markSynced(seq, st)
		if r.OnApplied != nil {
			r.OnApplied(st)
		}
		r.conntrackHygiene(ctx, prev, prevValid, st, local, now)
	} else {
		r.markSynced(seq, st)
	}
	// reported only after the dataplane of this sync was applied
	if err := r.reportSteering(ctx, svcEligible); err != nil {
		errs = append(errs, err)
	}
	return res, errors.Join(errs...)
}

// reportSteering annotates the agent's pod with the Service-mode egresses
// this node is eligible for and whose state the dataplane holds (steering
// installed for every assigned egress IP), on change. It is not tied to the
// assignment itself: implementations such as kube-vip (svc_election) assign
// the address only once a node with a ready endpoint announces it.
func (r *Reconciler) reportSteering(ctx context.Context, names []string) error {
	if r.Cfg.PodName == "" || !r.lastValid {
		return nil
	}
	names = slices.Clone(names)
	sort.Strings(names)
	val := strings.Join(names, ",")
	if r.reported != nil && *r.reported == val {
		return nil
	}
	var v any = val
	if val == "" {
		v = nil // remove the annotation
	}
	body, _ := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]any{egressv1.AnnotationSteering: v}}})
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: r.Cfg.PodName, Namespace: r.Cfg.Namespace}}
	if err := r.Patch(ctx, pod, client.RawPatch(types.MergePatchType, body)); err != nil {
		return fmt.Errorf("annotating own pod %s/%s with the steered egresses: %w", r.Cfg.Namespace, r.Cfg.PodName, err)
	}
	r.reported = &val
	log.FromContext(ctx).Info("steering for announce mode Service", "egressnats", val)
	return nil
}

// nodeInternalPrefixes returns every node InternalIP as a host prefix
// (/32 or /128), sorted and de-duplicated.
func nodeInternalPrefixes(nodes []corev1.Node) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for i := range nodes {
		for _, a := range nodes[i].Status.Addresses {
			if a.Type != corev1.NodeInternalIP {
				continue
			}
			ip, err := netip.ParseAddr(a.Address)
			if err != nil {
				continue
			}
			ip = ip.Unmap()
			p := netip.PrefixFrom(ip, ip.BitLen())
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

// nodeTunnelAddr returns the node's tunnel endpoint: its first InternalIP of
// family fam (4 or 6; 0: of any family).
func nodeTunnelAddr(n *corev1.Node, fam int) (netip.Addr, bool) {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		ip, err := netip.ParseAddr(a.Address)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || (fam == 4 && !ip.Is4()) || (fam == 6 && !ip.Is6()) {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}

// localPod is a pod bound to this node as the agent sees it: from the
// informer cache, or (not cached yet) from a CNI registration.
type localPod struct {
	pod      *corev1.Pod
	nsLabels map[string]string // set for registry-only pods whose namespace is not cached
	ips      []netip.Addr
	created  time.Time
}

// localPods returns the non-terminal, non-hostNetwork pods bound to node.
// A pod's addresses come from its active CNI registrations when there are
// any (the plugin reports them before the pod status has them), none when
// all its sandboxes were deleted (CNI DEL; the status may still list the
// old address), and from status.podIPs otherwise (pods created before the
// agent, or with the chain absent). Registered pods that the informer has
// not seen yet are included for registryGrace.
func localPods(pods []corev1.Pod, nodeName string, views map[string]cni.PodView, nsLabels map[string]map[string]string, now time.Time) []localPod {
	var out []localPod
	seen := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName != nodeName || p.Spec.HostNetwork || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		seen[string(p.UID)] = true
		lp := localPod{pod: p, created: p.CreationTimestamp.Time}
		v := views[string(p.UID)]
		switch {
		case v.Active:
			lp.ips = v.IPs
		case v.Known: // every sandbox deleted
		default:
			raw := []string{}
			for _, pip := range p.Status.PodIPs {
				raw = append(raw, pip.IP)
			}
			if len(raw) == 0 && p.Status.PodIP != "" {
				raw = append(raw, p.Status.PodIP)
			}
			for _, s := range raw {
				if ip, err := netip.ParseAddr(s); err == nil {
					lp.ips = append(lp.ips, ip.Unmap())
				}
			}
		}
		out = append(out, lp)
	}
	uids := make([]string, 0, len(views))
	for uid := range views {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	for _, uid := range uids {
		v := views[uid]
		if seen[uid] || !v.Active || now.Sub(v.Latest.Added) > registryGrace {
			continue
		}
		reg := v.Latest
		p := &corev1.Pod{}
		p.Name, p.Namespace, p.UID, p.Labels = reg.Name, reg.Namespace, types.UID(reg.UID), reg.Labels
		p.Spec.NodeName = nodeName
		p.Status.Phase = corev1.PodPending
		lp := localPod{pod: p, ips: v.IPs, created: reg.Added}
		if _, ok := nsLabels[reg.Namespace]; !ok {
			lp.nsLabels = reg.NSLabels
			if lp.nsLabels == nil {
				lp.nsLabels = map[string]string{}
			}
		}
		out = append(out, lp)
	}
	return out
}

// selects reports whether e selects a pod with these labels in a namespace
// with these labels.
func selects(e *egressv1.EgressNAT, podLabels, nsLabels map[string]string, nsKnown bool) (bool, error) {
	podSel, err := metav1.LabelSelectorAsSelector(&e.Spec.PodSelector)
	if err != nil {
		return false, err
	}
	if !podSel.Matches(labels.Set(podLabels)) {
		return false, nil
	}
	if e.Spec.NamespaceSelector != nil {
		nsSel, err := metav1.LabelSelectorAsSelector(e.Spec.NamespaceSelector)
		if err != nil {
			return false, err
		}
		if !nsKnown || !nsSel.Matches(labels.Set(nsLabels)) {
			return false, nil
		}
	}
	return true, nil
}

// selectedLocal returns the addresses of family fam of the local pods e
// selects, and whether a block of this family is needed: a selected pod has
// an address of the family, or has no address yet (a block is claimed as
// soon as a selected pod is scheduled to the node, for every family of the
// egress, before its sandbox exists).
func selectedLocal(pods []localPod, e *egressv1.EgressNAT, nsLabels map[string]map[string]string, fam egressv1.Family) ([]netip.Addr, bool, int, error) {
	var out []netip.Addr
	bound := false
	npods := 0
	for _, lp := range pods {
		nl, known := nsLabels[lp.pod.Namespace]
		if lp.nsLabels != nil {
			nl, known = lp.nsLabels, true
		}
		ok, err := selects(e, lp.pod.Labels, nl, known)
		if err != nil {
			return nil, false, 0, err
		}
		if !ok {
			continue
		}
		needs := false
		if len(lp.ips) == 0 {
			bound = true // no address yet: claim for every family of the egress
			needs = true
		}
		for _, ip := range lp.ips {
			if egressv1.FamilyOf(ip) == fam {
				out = append(out, ip)
				bound = true
				needs = true
			}
		}
		if needs {
			npods++
		}
	}
	return out, bound, npods, nil
}

func famNum(f egressv1.Family) int {
	if f == egressv1.FamilyIPv4 {
		return 4
	}
	return 6
}

func isActive(b *egressv1.PortBlock) bool { return b.Status.State != egressv1.BlockDraining }

func toRange(b *egressv1.PortBlock) dataplane.PortRange {
	return dataplane.PortRange{Start: uint16(b.Spec.Start), End: uint16(b.Spec.End)}
}

func policyOf(e *egressv1.EgressNAT) dataplane.UnavailablePolicy {
	switch e.Spec.EffectiveOnUnavailable() {
	case egressv1.OnUnavailableHold:
		return dataplane.UnavailableHold
	case egressv1.OnUnavailableAllow:
		return dataplane.UnavailableAllow
	}
	return dataplane.UnavailableDrop
}

// syncEgress decides blocks for one egress and returns its desired state.
// API write errors are returned together with the best state that can be
// applied without them (never a nil state because of an API error).
func (r *Reconciler) syncEgress(ctx context.Context, e *egressv1.EgressNAT, node *corev1.Node, nodeAddr netip.Addr,
	pods []localPod, nsLabels map[string]map[string]string, all []egressv1.PortBlock, eligible bool, nodeIPs []netip.Prefix, now time.Time, snap *nodeSnap) (*dataplane.EgressState, bool, error) {
	var apiErrs []error

	ips, _ := e.Spec.ParseEgressIPs()
	excluded, _ := e.Spec.ParseExcludedCIDRs()
	destinations, _ := e.Spec.ParseDestinations()
	bypass, _ := e.Spec.ParseBypassCIDRs()
	// Node addresses are never NATed (node-to-pod traffic, host-network pods,
	// kubelet, API server...), in addition to spec.excludedCIDRs.
	excluded = append(excluded, nodeIPs...)
	minP, maxP, bs := e.Spec.EffectiveRange()
	cfg := alloc.Config{Min: minP, Max: maxP, BlockSize: bs}

	service := e.Spec.EffectiveAnnounceMode() == egressv1.AnnounceService
	isGW := !service && eligible && r.Elector.IsLeader(e.Name)
	// steer[fam]: this node steers return traffic of the family (Builtin: it
	// holds the lease; Service: it is eligible and the address is assigned)
	steer := map[egressv1.Family]bool{}
	assigned := e.AssignedEgressIPs()
	for fam := range ips {
		k := famKey{e.Name, fam}
		if !service {
			steer[fam] = isGW
			delete(r.lastSteer, k)
			continue
		}
		if eligible && assigned[fam] {
			if r.lastSteer == nil {
				r.lastSteer = map[famKey]time.Time{}
			}
			r.lastSteer[k] = now
			steer[fam] = true
		} else if t, ok := r.lastSteer[k]; ok && now.Sub(t) < r.Cfg.SteerGrace {
			steer[fam] = true // withdrawing: keep steering for a while
		} else {
			delete(r.lastSteer, k)
		}
	}
	snap.gateway[e.Name] = isGW
	for _, v := range steer {
		snap.gateway[e.Name] = snap.gateway[e.Name] || v
	}
	if err := r.syncGatewayStatus(ctx, e, node.Name, isGW); err != nil {
		apiErrs = append(apiErrs, err)
	}

	es := dataplane.EgressState{Name: e.Name}
	retry := false
	for _, fam := range []egressv1.Family{egressv1.FamilyIPv4, egressv1.FamilyIPv6} {
		ip, ok := ips[fam]
		if !ok {
			continue
		}
		local, bound, npods, err := selectedLocal(pods, e, nsLabels, fam)
		if err != nil {
			return nil, false, err
		}

		var own []*egressv1.PortBlock
		var remote []*egressv1.PortBlock
		var taken []alloc.Block
		for i := range all {
			b := &all[i]
			if b.Spec.EgressNAT != e.Name || b.Spec.Family != fam {
				continue
			}
			taken = append(taken, alloc.Block{Start: int(b.Spec.Start), End: int(b.Spec.End)})
			if b.Spec.NodeName != node.Name {
				remote = append(remote, b)
				continue
			}
			if b.Spec.EgressIP != ip.String() || cfg.CheckBlock(int(b.Spec.Start), int(b.Spec.End)) != nil {
				continue // invalid: left for the controller to garbage-collect
			}
			own = append(own, b.DeepCopy())
		}

		// Usage per owned block.
		usageKnown := true
		usage := map[int]int{}
		info := make([]BlockInfo, 0, len(own))
		for _, b := range own {
			u, err := r.DP.Usage(ctx, ip, toRange(b))
			if err != nil {
				usageKnown = false
				log.FromContext(ctx).V(1).Info("dataplane usage unavailable", "egressnat", e.Name, "block", b.Name, "error", err.Error())
			}
			usage[int(b.Spec.Start)] = u
			bi := BlockInfo{Start: int(b.Spec.Start), Draining: !isActive(b), Usage: u}
			if bi.Draining {
				if b.Status.DrainingSince == nil {
					if err := r.setState(ctx, b, egressv1.BlockDraining, now); err != nil {
						apiErrs = append(apiErrs, err)
						t := metav1.NewTime(now)
						b.Status.DrainingSince = &t // keep deciding with "draining since now"
					}
				}
				bi.DrainingSince = b.Status.DrainingSince.Time
			}
			info = append(info, bi)
		}

		fk := famKey{e.Name, fam}
		r.M.touch(e.Name, string(fam))
		switch {
		case len(own) == 0:
			delete(r.usageOK, fk)
		case usageKnown:
			if r.usageOK == nil {
				r.usageOK = map[famKey]time.Time{}
			}
			r.usageOK[fk] = now
		default:
			r.M.usageErrors.WithLabelValues(e.Name, string(fam)).Inc()
		}

		d := Decide(DecideInput{
			HasLocalPods: bound, Blocks: info, BlockSize: bs, UsageKnown: usageKnown, Now: now,
			GrowThreshold: r.Cfg.GrowThreshold, ShrinkThreshold: r.Cfg.ShrinkThreshold, DrainGrace: r.Cfg.DrainGrace,
		})
		byStart := map[int]*egressv1.PortBlock{}
		for _, b := range own {
			byStart[int(b.Spec.Start)] = b
		}
		removed := map[int]bool{}
		for _, s := range d.Delete {
			b := byStart[s]
			if err := r.Delete(ctx, b); err != nil && !apierrors.IsNotFound(err) {
				apiErrs = append(apiErrs, err)
				continue
			}
			r.ov.deleted(b.Name, now)
			removed[s] = true
			r.M.releases.WithLabelValues(e.Name, string(fam)).Inc()
			log.FromContext(ctx).Info("released port block", "block", b.Name)
		}
		for _, s := range d.Drain {
			if err := r.setState(ctx, byStart[s], egressv1.BlockDraining, now); err != nil {
				apiErrs = append(apiErrs, err)
				continue
			}
			r.M.drains.WithLabelValues(e.Name, string(fam)).Inc()
			log.FromContext(ctx).Info("draining port block", "block", byStart[s].Name)
		}
		if d.Undrain >= 0 {
			if err := r.setState(ctx, byStart[d.Undrain], egressv1.BlockActive, now); err != nil {
				apiErrs = append(apiErrs, err)
			} else {
				r.M.undrains.WithLabelValues(e.Name, string(fam)).Inc()
				log.FromContext(ctx).Info("reactivated port block", "block", byStart[d.Undrain].Name)
			}
		}
		if d.Claim {
			nb, outcome, err := r.claim(ctx, e, node, fam, ip, cfg, nodeAddr, taken)
			if err != nil {
				apiErrs = append(apiErrs, err)
				outcome = claimRetry
			}
			switch outcome {
			case claimed:
				own = append(own, nb)
				byStart[int(nb.Spec.Start)] = nb
				r.ov.created(*nb, now)
				log.FromContext(ctx).Info("claimed port block", "block", nb.Name)
			case claimExhausted:
				// at most once a minute per egress/family: client-go's event
				// spam filter (burst 25 per source and object) would otherwise
				// swallow every other event of the egress (LeakGuardDrop)
				if r.rateOK("PortsExhausted/"+e.Name+"/"+string(fam), now, time.Minute) {
					r.event(e, corev1.EventTypeWarning, "PortsExhausted", "node %s cannot claim another %s port block: range exhausted", node.Name, fam)
				}
			case claimRetry:
				retry = true
			}
		}

		fs := dataplane.FamilyState{Family: famNum(fam), EgressIP: ip, LocalPodIPs: local, IsGateway: steer[fam], ServiceMode: service, OnUnavailable: policyOf(e)}
		for _, b := range own {
			if removed[int(b.Spec.Start)] {
				continue
			}
			if isActive(b) {
				fs.ActiveBlocks = append(fs.ActiveBlocks, toRange(b))
			} else {
				fs.DrainingBlocks = append(fs.DrainingBlocks, toRange(b))
			}
		}
		if steer[fam] {
			for _, b := range remote {
				na, err := netip.ParseAddr(b.Spec.NodeAddress)
				if err != nil {
					continue
				}
				fs.RemoteBlocks = append(fs.RemoteBlocks, dataplane.RemoteBlock{
					Range: toRange(b), NodeName: b.Spec.NodeName, NodeAddr: na.Unmap()})
			}
		}
		for _, p := range excluded {
			if p.Addr().Is4() == ip.Is4() {
				fs.ExcludedCIDRs = append(fs.ExcludedCIDRs, p)
			}
		}
		fsnap := famSnap{egress: e.Name, family: string(fam), pods: npods, usageKnown: usageKnown, usageOK: r.usageOK[fk]}
		for _, b := range own {
			if removed[int(b.Spec.Start)] {
				continue
			}
			bs := blockSnap{start: int(b.Spec.Start), capacity: int(b.Spec.End-b.Spec.Start) + 1, inUse: usage[int(b.Spec.Start)]}
			fsnap.blocks = append(fsnap.blocks, bs)
			if isActive(b) {
				fsnap.active++
				fsnap.capacity += bs.capacity
				fsnap.inUse += bs.inUse
			} else {
				fsnap.draining++
			}
		}
		if steer[fam] {
			nodesSeen := map[string]bool{}
			for _, rb := range fs.RemoteBlocks {
				nodesSeen[rb.NodeName] = true
			}
			fsnap.remoteBlocks, fsnap.remoteNodes = len(fs.RemoteBlocks), len(nodesSeen)
		}
		sort.Slice(fsnap.blocks, func(i, j int) bool { return fsnap.blocks[i].start < fsnap.blocks[j].start })
		snap.fams = append(snap.fams, fsnap)
		fs.Destinations = egressv1.PrefixesOfFamily(destinations, fam)
		fs.BypassCIDRs = egressv1.PrefixesOfFamily(bypass, fam)
		if len(fs.LocalPodIPs) > 0 || len(fs.ActiveBlocks) > 0 || len(fs.DrainingBlocks) > 0 || steer[fam] {
			es.Families = append(es.Families, fs)
		}
	}
	if len(es.Families) == 0 {
		return nil, retry, errors.Join(apiErrs...)
	}
	return &es, retry, errors.Join(apiErrs...)
}

// syncGatewayStatus keeps status.gatewayNode consistent with the lease holder.
func (r *Reconciler) syncGatewayStatus(ctx context.Context, e *egressv1.EgressNAT, me string, isGW bool) error {
	switch {
	case isGW && e.Status.GatewayNode != me:
		patch := client.MergeFrom(e.DeepCopy())
		e.Status.GatewayNode = me
		if err := r.Status().Patch(ctx, e, patch); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		r.event(e, corev1.EventTypeNormal, "GatewayElected", "node %s is now the gateway", me)
	case !isGW && e.Status.GatewayNode == me:
		patch := client.MergeFromWithOptions(e.DeepCopy(), client.MergeFromWithOptimisticLock{})
		e.Status.GatewayNode = ""
		if err := r.Status().Patch(ctx, e, patch); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return err
		}
	}
	return nil
}

func (r *Reconciler) setState(ctx context.Context, b *egressv1.PortBlock, state egressv1.BlockState, now time.Time) error {
	orig := b.DeepCopy()
	patch := client.MergeFrom(orig)
	b.Status.State = state
	if state == egressv1.BlockDraining {
		t := metav1.NewTime(now)
		b.Status.DrainingSince = &t
	} else {
		b.Status.DrainingSince = nil
	}
	if err := r.Status().Patch(ctx, b, patch); err != nil {
		b.Status = orig.Status // not written: decide with what the API has
		if apierrors.IsNotFound(err) {
			// deleted meanwhile (garbage collection of a deleted EgressNAT,
			// the controller): nothing left to drain
			return nil
		}
		return err
	}
	r.ov.updated(*b, now)
	return nil
}

type claimOutcome int

const (
	claimed claimOutcome = iota
	claimExhausted
	claimRetry // attempts used up by collisions; try again soon
)

// claim creates one PortBlock using the deterministic name, trying candidates
// in node-specific order until one Create succeeds.
func (r *Reconciler) claim(ctx context.Context, e *egressv1.EgressNAT, node *corev1.Node, fam egressv1.Family, ip netip.Addr,
	cfg alloc.Config, nodeAddr netip.Addr, taken []alloc.Block) (*egressv1.PortBlock, claimOutcome, error) {

	tries := 0
	maxTries := r.Cfg.MaxClaimTries
	if maxTries <= 0 {
		maxTries = 8
	}
	for _, c := range alloc.Candidates(cfg.Blocks(), node.Name) {
		if alloc.OverlapsAny(c, taken) {
			continue
		}
		if tries >= maxTries {
			return nil, claimRetry, nil
		}
		tries++
		nb := &egressv1.PortBlock{
			ObjectMeta: metav1.ObjectMeta{
				Name: alloc.BlockName(e.Name, famNum(fam), c.Start),
				Labels: map[string]string{
					egressv1.LabelEgressNAT: e.Name,
					egressv1.LabelNode:      node.Name,
				},
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "v1", Kind: "Node", Name: node.Name, UID: node.UID},
					{APIVersion: egressv1.GroupVersion.String(), Kind: "EgressNAT", Name: e.Name, UID: e.UID},
				},
			},
			Spec: egressv1.PortBlockSpec{
				EgressNAT: e.Name, Family: fam, EgressIP: ip.String(),
				Start: int32(c.Start), End: int32(c.End),
				NodeName: node.Name, NodeAddress: nodeAddr.String(),
			},
			Status: egressv1.PortBlockStatus{State: egressv1.BlockActive},
		}
		err := r.Create(ctx, nb)
		if err == nil {
			r.M.claims.WithLabelValues(e.Name, string(fam), claimResultClaimed).Inc()
			return nb, claimed, nil
		}
		if apierrors.IsAlreadyExists(err) {
			r.M.claims.WithLabelValues(e.Name, string(fam), claimResultCollision).Inc()
			taken = append(taken, c)
			continue
		}
		r.M.claims.WithLabelValues(e.Name, string(fam), claimResultError).Inc()
		return nil, claimed, err
	}
	r.M.claims.WithLabelValues(e.Name, string(fam), claimResultExhausted).Inc()
	return nil, claimExhausted, nil
}

var _ = ctrl.Result{}

// publishMetrics exports the snapshot of this sync and deletes the series of
// egresses and families that are gone (byName: the valid, live egresses).
func (r *Reconciler) publishMetrics(snap nodeSnap, byName map[string]*egressv1.EgressNAT) {
	sort.Slice(snap.fams, func(i, j int) bool {
		if snap.fams[i].egress != snap.fams[j].egress {
			return snap.fams[i].egress < snap.fams[j].egress
		}
		return snap.fams[i].family < snap.fams[j].family
	})
	r.M.publish(snap)
	curFam := map[famKey]bool{}
	for _, f := range snap.fams {
		curFam[famKey{f.egress, egressv1.Family(f.family)}] = true
	}
	for k := range r.knownFam {
		if !curFam[k] {
			r.M.forgetFamily(k.egress, string(k.fam))
			delete(r.usageOK, k)
		}
	}
	for n := range r.knownEgress {
		if byName[n] == nil {
			r.M.forgetEgress(n)
		}
	}
	r.knownFam = curFam
	r.knownEgress = map[string]bool{}
	for n := range byName {
		r.knownEgress[n] = true
	}
}
