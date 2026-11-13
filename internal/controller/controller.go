// Package controller is the central control plane: it validates EgressNAT
// objects, garbage-collects stale or invalid PortBlocks and maintains status.
package controller

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/srv6-nat/srv6-nat/api/v1alpha1"
	"github.com/srv6-nat/srv6-nat/internal/alloc"
)

// Reconciler reconciles the whole set of EgressNATs and PortBlocks on every
// request (the cluster-wide object counts are small).
type Reconciler struct {
	client.Client
	Recorder record.EventRecorder
	Period   time.Duration // periodic resync, default 60s
	// M holds the metrics (default: private, unregistered; Setup registers one).
	M *Metrics

	mOnce sync.Once
}

func (r *Reconciler) metrics() *Metrics {
	r.mOnce.Do(func() {
		if r.M == nil {
			r.M = NewMetrics()
		}
	})
	return r.M
}

// AddToScheme registers the types the controller uses.
func AddToScheme(s *runtime.Scheme) error {
	if err := corev1.AddToScheme(s); err != nil {
		return err
	}
	return egressv1.AddToScheme(s)
}

// Setup registers the controller with the manager.
func Setup(mgr ctrl.Manager) error {
	m := NewMetrics()
	if err := m.Register(metrics.Registry); err != nil {
		return err
	}
	r := &Reconciler{Client: mgr.GetClient(), Recorder: mgr.GetEventRecorderFor("srv6-nat-controller"), M: m}
	toKey := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("egressnat").
		Watches(&egressv1.EgressNAT{}, toKey).
		Watches(&egressv1.PortBlock{}, toKey).
		Watches(&corev1.Node{}, toKey).
		Complete(r)
}

func (r *Reconciler) event(obj client.Object, typ, reason, format string, args ...any) {
	if r.Recorder != nil {
		r.Recorder.Eventf(obj, typ, reason, format, args...)
	}
}

// BlockVerdict says whether a block must be deleted, and why.
type BlockVerdict struct {
	Delete bool
	Reason string
	Code   string // metrics label (Reason* constants)
}

// CheckBlock applies the per-block safety-net rules. egress is nil when the
// EgressNAT does not exist; nodes is the set of existing node names.
func CheckBlock(b *egressv1.PortBlock, egress *egressv1.EgressNAT, nodes map[string]bool) BlockVerdict {
	if egress == nil {
		return BlockVerdict{true, "EgressNAT " + b.Spec.EgressNAT + " no longer exists", ReasonEgressDeleted}
	}
	if !nodes[b.Spec.NodeName] {
		return BlockVerdict{true, "node " + b.Spec.NodeName + " no longer exists", ReasonNodeDeleted}
	}
	ips, err := egress.Spec.ParseEgressIPs()
	if err != nil || egress.Spec.Validate() != nil {
		// Cannot judge blocks against an invalid spec; keep them.
		return BlockVerdict{}
	}
	want, ok := ips[b.Spec.Family]
	if !ok || want.String() != b.Spec.EgressIP {
		return BlockVerdict{true, "egressIP does not match the EgressNAT for family " + string(b.Spec.Family), ReasonEgressIP}
	}
	minP, maxP, bs := egress.Spec.EffectiveRange()
	if err := (alloc.Config{Min: minP, Max: maxP, BlockSize: bs}).CheckBlock(int(b.Spec.Start), int(b.Spec.End)); err != nil {
		return BlockVerdict{true, "not a valid block for the current spec: " + err.Error(), ReasonInvalidBlock}
	}
	return BlockVerdict{}
}

// younger orders blocks by creation time, ties broken by name.
func younger(a, b *egressv1.PortBlock) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return b.CreationTimestamp.Before(&a.CreationTimestamp)
	}
	return a.Name > b.Name
}

type grpKey struct {
	egress string
	fam    egressv1.Family
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	logger := log.FromContext(ctx)
	period := r.Period
	if period == 0 {
		period = 60 * time.Second
	}
	res := reconcile.Result{RequeueAfter: period}

	var egresses egressv1.EgressNATList
	var blocks egressv1.PortBlockList
	var nodeList corev1.NodeList
	for _, l := range []client.ObjectList{&egresses, &blocks, &nodeList} {
		if err := r.List(ctx, l); err != nil {
			return res, err
		}
	}
	nodes := map[string]bool{}
	for _, n := range nodeList.Items {
		nodes[n.Name] = true
	}
	byName := map[string]*egressv1.EgressNAT{}
	for i := range egresses.Items {
		byName[egresses.Items[i].Name] = &egresses.Items[i]
	}

	// Per-block safety net.
	survivors := map[grpKey][]*egressv1.PortBlock{}
	deleted := map[string]bool{}
	del := func(b *egressv1.PortBlock, reason, code string) error {
		logger.Info("deleting PortBlock", "block", b.Name, "reason", reason)
		if err := r.Delete(ctx, b); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		deleted[b.Name] = true
		r.metrics().gc.WithLabelValues(code).Inc()
		return nil
	}
	for i := range blocks.Items {
		b := &blocks.Items[i]
		eg := byName[b.Spec.EgressNAT]
		if eg != nil && eg.DeletionTimestamp != nil {
			continue // owner-reference GC handles it
		}
		if b.DeletionTimestamp != nil {
			continue
		}
		if v := CheckBlock(b, eg, nodes); v.Delete {
			if err := del(b, v.Reason, v.Code); err != nil {
				return res, err
			}
			continue
		}
		k := grpKey{b.Spec.EgressNAT, b.Spec.Family}
		survivors[k] = append(survivors[k], b)
	}

	// Overlap detection: should be impossible, delete the younger block.
	for k, list := range survivors {
		sort.Slice(list, func(i, j int) bool { return list[i].Spec.Start < list[j].Spec.Start })
		ranges := make([]alloc.Block, len(list))
		for i, b := range list {
			ranges[i] = alloc.Block{Start: int(b.Spec.Start), End: int(b.Spec.End)}
		}
		for _, p := range alloc.FindOverlaps(ranges) {
			a, b := list[p[0]], list[p[1]]
			if deleted[a.Name] || deleted[b.Name] {
				continue
			}
			victim := b
			if younger(a, b) {
				victim = a
			}
			if eg := byName[k.egress]; eg != nil {
				r.event(eg, corev1.EventTypeWarning, "OverlappingPortBlocks", "blocks %s and %s overlap; deleting %s", a.Name, b.Name, victim.Name)
			}
			if err := del(victim, "overlaps another block", ReasonOverlap); err != nil {
				return res, err
			}
		}
	}

	// Status.
	overlaps := DestinationOverlaps(egresses.Items)
	var errs []error
	var snap []egressSnap
	for i := range egresses.Items {
		e := &egresses.Items[i]
		if e.DeletionTimestamp != nil {
			continue
		}
		v4, v6 := survivors2(survivors[grpKey{e.Name, egressv1.FamilyIPv4}], deleted), survivors2(survivors[grpKey{e.Name, egressv1.FamilyIPv6}], deleted)
		snap = append(snap, r.snapshot(e, survivors, deleted, nodes, overlaps[e.Name] != ""))
		if err := r.updateStatus(ctx, e, v4, v6, nodes, overlaps[e.Name]); err != nil {
			errs = append(errs, err)
		}
	}
	sortSnap(snap)
	r.metrics().publish(snap)
	if len(errs) > 0 {
		return res, fmt.Errorf("status update: %v", errs)
	}
	return res, nil
}

// snapshot computes the metrics of one egress (from the same survivors the
// status is derived from; the status itself is not read back).
func (r *Reconciler) snapshot(e *egressv1.EgressNAT, survivors map[grpKey][]*egressv1.PortBlock, deleted map[string]bool, nodes map[string]bool, overlap bool) egressSnap {
	s := egressSnap{name: e.Name, valid: e.Spec.Validate() == nil, overlap: overlap,
		gateway: e.Status.GatewayNode != "" && nodes[e.Status.GatewayNode]}
	if !s.valid {
		s.overlap = false
		return s
	}
	ips, _ := e.Spec.ParseEgressIPs()
	minP, maxP, bs := e.Spec.EffectiveRange()
	total := alloc.Config{Min: minP, Max: maxP, BlockSize: bs}.Total()
	for _, fam := range []egressv1.Family{egressv1.FamilyIPv4, egressv1.FamilyIPv6} {
		if _, ok := ips[fam]; !ok {
			continue
		}
		fc := famCount{family: string(fam), total: total}
		seen := map[string]bool{}
		for _, b := range survivors[grpKey{e.Name, fam}] {
			if deleted[b.Name] {
				continue
			}
			fc.allocated++
			seen[b.Spec.NodeName] = true
		}
		fc.nodes = len(seen)
		s.fams = append(s.fams, fc)
	}
	return s
}

func survivors2(l []*egressv1.PortBlock, deleted map[string]bool) int {
	n := 0
	for _, b := range l {
		if !deleted[b.Name] {
			n++
		}
	}
	return n
}

func (r *Reconciler) updateStatus(ctx context.Context, e *egressv1.EgressNAT, v4, v6 int, nodes map[string]bool, overlap string) error {
	orig := e.DeepCopy()
	st := &e.Status

	validErr := e.Spec.Validate()
	cond := metav1.Condition{Type: egressv1.ConditionValid, ObservedGeneration: e.Generation}
	if validErr != nil {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "InvalidSpec", validErr.Error()
	} else {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Valid", "spec is valid"
		if w := e.Spec.Warnings(); len(w) > 0 {
			cond.Message += "; warning: " + strings.Join(w, "; ")
		}
	}
	if old := meta.FindStatusCondition(orig.Status.Conditions, cond.Type); (old == nil || old.Message != cond.Message) && cond.Status == metav1.ConditionTrue && cond.Message != "spec is valid" {
		r.event(e, corev1.EventTypeWarning, "SpecWarning", "%s", cond.Message)
	}
	meta.SetStatusCondition(&st.Conditions, cond)
	if validErr == nil && overlap != "" {
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: egressv1.ConditionDestinationOverlap, ObservedGeneration: e.Generation,
			Status: metav1.ConditionTrue, Reason: "IdenticalDestination", Message: overlap})
	} else {
		meta.RemoveStatusCondition(&st.Conditions, egressv1.ConditionDestinationOverlap)
	}

	if validErr == nil {
		ips, _ := e.Spec.ParseEgressIPs()
		minP, maxP, bs := e.Spec.EffectiveRange()
		total := int32(alloc.Config{Min: minP, Max: maxP, BlockSize: bs}.Total())
		st.Blocks = egressv1.BlockStatus{}
		if _, ok := ips[egressv1.FamilyIPv4]; ok {
			st.Blocks.IPv4 = &egressv1.BlockCount{Allocated: int32(v4), Total: total}
		}
		if _, ok := ips[egressv1.FamilyIPv6]; ok {
			st.Blocks.IPv6 = &egressv1.BlockCount{Allocated: int32(v6), Total: total}
		}
	}

	gw := metav1.Condition{Type: egressv1.ConditionGatewayElected, ObservedGeneration: e.Generation}
	switch {
	case st.GatewayNode == "":
		gw.Status, gw.Reason, gw.Message = metav1.ConditionFalse, "NoGateway", "no gateway node has been elected"
	case !nodes[st.GatewayNode]:
		gw.Status, gw.Reason, gw.Message = metav1.ConditionFalse, "GatewayNodeGone", "gateway node "+st.GatewayNode+" does not exist"
	default:
		gw.Status, gw.Reason, gw.Message = metav1.ConditionTrue, "Elected", "gateway node is "+st.GatewayNode
	}
	meta.SetStatusCondition(&st.Conditions, gw)

	if equalStatus(&orig.Status, st) {
		return nil
	}
	if err := r.Status().Patch(ctx, e, client.MergeFrom(orig)); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

func equalStatus(a, b *egressv1.EgressNATStatus) bool {
	return a.GatewayNode == b.GatewayNode && countEq(a.Blocks.IPv4, b.Blocks.IPv4) && countEq(a.Blocks.IPv6, b.Blocks.IPv6) &&
		condsEq(a.Conditions, b.Conditions)
}

func countEq(a, b *egressv1.BlockCount) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func condsEq(a, b []metav1.Condition) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type || a[i].Status != b[i].Status || a[i].Reason != b[i].Reason ||
			a[i].Message != b[i].Message || a[i].ObservedGeneration != b[i].ObservedGeneration {
			return false
		}
	}
	return true
}

// DestinationOverlaps finds, per EgressNAT name, the other EgressNATs that list
// an identical destination prefix of the same family (only prefixes of a
// family for which both have an egress IP count). Purely informational: the
// selectors are not compared, and if both select a pod the smallest name wins
// that destination. The value is the condition message ("" = no overlap).
func DestinationOverlaps(items []egressv1.EgressNAT) map[string]string {
	users := map[netip.Prefix][]string{}
	for i := range items {
		e := &items[i]
		if e.DeletionTimestamp != nil || e.Spec.Validate() != nil {
			continue
		}
		ips, _ := e.Spec.ParseEgressIPs()
		dst, _ := e.Spec.ParseDestinations()
		seen := map[netip.Prefix]bool{}
		for _, p := range dst {
			if _, ok := ips[egressv1.FamilyOf(p.Addr())]; !ok || seen[p] {
				continue
			}
			seen[p] = true
			users[p] = append(users[p], e.Name)
		}
	}
	per := map[string][]string{}
	var prefixes []netip.Prefix
	for p := range users {
		prefixes = append(prefixes, p)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if c := prefixes[i].Addr().Compare(prefixes[j].Addr()); c != 0 {
			return c < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	for _, p := range prefixes {
		names := users[p]
		if len(names) < 2 {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			var others []string
			for _, o := range names {
				if o != n {
					others = append(others, o)
				}
			}
			per[n] = append(per[n], fmt.Sprintf("%s also used by %s", p, strings.Join(others, ", ")))
		}
	}
	out := map[string]string{}
	for n, l := range per {
		out[n] = "identical destination prefix: " + strings.Join(l, "; ") + " (if they select the same pod, the smallest EgressNAT name wins)"
	}
	return out
}
