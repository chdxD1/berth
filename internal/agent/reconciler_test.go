// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/alloc"
	"github.com/chdxD1/berth/internal/dataplane"
)

var t0 = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

type fakeElector struct {
	leader map[string]bool
	wanted []string
}

func (f *fakeElector) Sync(_ context.Context, w []string) { f.wanted = w }
func (f *fakeElector) IsLeader(n string) bool             { return f.leader[n] }

type env struct {
	t   *testing.T
	c   client.Client
	dp  *dataplane.Fake
	el  *fakeElector
	r   *Reconciler
	clk time.Time
}

func scheme(t *testing.T) *runtime.Scheme {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func node(name, ip string, lbls map[string]string) *corev1.Node {
	n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbls, UID: "uid-" + "node-" + "x"}}
	if ip != "" {
		n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.0.1"}, {Type: corev1.NodeInternalIP, Address: ip}}
	}
	return n
}

func pod(name, nodeName, ip string, lbls map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Labels: lbls},
		Spec:       corev1.PodSpec{NodeName: nodeName},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: ip}}},
	}
}

func egress(name string, ips ...string) *egressv1.EgressNAT {
	return &egressv1.EgressNAT{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: "uid-" + "egress"},
		Spec: egressv1.EgressNATSpec{
			EgressIPs:   ips,
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PortRange:   egressv1.PortRange{Min: 1024, Max: 65535}, BlockSize: 512,
			ExcludedCIDRs: []string{"10.244.0.0/16", "fd00::/48"},
		},
	}
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	c := fake.NewClientBuilder().WithScheme(scheme(t)).
		WithStatusSubresource(&egressv1.EgressNAT{}, &egressv1.PortBlock{}).
		WithObjects(objs...).Build()
	e := &env{t: t, c: c, dp: dataplane.NewFake(), el: &fakeElector{leader: map[string]bool{}}, clk: t0}
	cfg := DefaultConfig()
	cfg.NodeName = "n1"
	cfg.Namespace = "berth-system"
	e.r = &Reconciler{Client: c, Cfg: cfg, DP: e.dp, Elector: e.el, Recorder: record.NewFakeRecorder(100), Now: func() time.Time { return e.clk }}
	return e
}

func (e *env) sync() {
	e.t.Helper()
	if _, err := e.r.Reconcile(context.Background(), reconcile.Request{}); err != nil {
		e.t.Fatalf("reconcile: %v", err)
	}
}

func (e *env) blocks() map[string]egressv1.PortBlock {
	var l egressv1.PortBlockList
	if err := e.c.List(context.Background(), &l); err != nil {
		e.t.Fatal(err)
	}
	m := map[string]egressv1.PortBlock{}
	for _, b := range l.Items {
		m[b.Name] = b
	}
	return m
}

func (e *env) state() dataplane.State {
	s, ok := e.dp.Last()
	if !ok {
		e.t.Fatal("dataplane never applied")
	}
	return s
}

func firstCandidate(node string, size int) int {
	return alloc.Candidates(alloc.Config{Min: 1024, Max: 65535, BlockSize: size}.Blocks(), node)[0].Start
}

func baseObjs() []client.Object {
	return []client.Object{
		node("n1", "fc00:f853:ccd:e793:0:242:ac12:3", map[string]string{"gw": "true"}),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		egress("web", "172.18.0.200", "fc00:f853:ccd:e793::200"),
	}
}

func ar(s, e uint16) dataplane.PortRange { return dataplane.PortRange{Start: s, End: e} }

func TestFirstPodClaimsBlock(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))...)
	e.sync()
	start := firstCandidate("n1", 512)
	name := alloc.BlockName("web", 4, start)
	bl := e.blocks()
	if len(bl) != 1 {
		t.Fatalf("blocks: %v", bl)
	}
	b, ok := bl[name]
	if !ok {
		t.Fatalf("want %s got %v", name, bl)
	}
	if b.Spec.NodeName != "n1" || b.Spec.Family != egressv1.FamilyIPv4 || b.Spec.EgressIP != "172.18.0.200" ||
		int(b.Spec.End) != start+511 || b.Spec.NodeAddress != "192.168.0.1" {
		t.Fatalf("spec: %+v", b.Spec)
	}
	if len(b.OwnerReferences) != 2 || b.OwnerReferences[0].Kind != "Node" || b.OwnerReferences[1].Kind != "EgressNAT" {
		t.Fatalf("owners: %+v", b.OwnerReferences)
	}
	st := e.state()
	if st.NodeName != "n1" || len(st.Egresses) != 1 {
		t.Fatalf("state: %+v", st)
	}
	fs := st.Egresses[0].Families
	if len(fs) != 1 || fs[0].Family != 4 || len(fs[0].LocalPodIPs) != 1 || fs[0].LocalPodIPs[0] != netip.MustParseAddr("10.244.1.5") ||
		len(fs[0].ActiveBlocks) != 1 || fs[0].ActiveBlocks[0] != ar(uint16(start), uint16(start+511)) || fs[0].IsGateway || len(fs[0].RemoteBlocks) != 0 {
		t.Fatalf("family state: %+v", fs)
	}
	// spec.excludedCIDRs of this family plus every node InternalIP of this family.
	if len(fs[0].ExcludedCIDRs) != 2 || fs[0].ExcludedCIDRs[0] != netip.MustParsePrefix("10.244.0.0/16") ||
		fs[0].ExcludedCIDRs[1] != netip.MustParsePrefix("192.168.0.1/32") {
		t.Fatalf("excluded must be v4 only (spec + node IPs): %v", fs[0].ExcludedCIDRs)
	}
	// Second sync: no extra claim, no re-apply.
	e.sync()
	if len(e.blocks()) != 1 || e.dp.ApplyCount() != 1 {
		t.Fatalf("blocks=%d applies=%d", len(e.blocks()), e.dp.ApplyCount())
	}
	// Forced resync after the period.
	e.clk = e.clk.Add(61 * time.Second)
	e.sync()
	if e.dp.ApplyCount() != 2 {
		t.Fatalf("applies=%d", e.dp.ApplyCount())
	}
}

func TestDualStackClaimsPerFamily(t *testing.T) {
	e := newEnv(t, append(baseObjs(),
		pod("p4", "n1", "10.244.1.5", map[string]string{"app": "web"}),
		pod("p6", "n1", "fd00:10::5", map[string]string{"app": "web"}))...)
	e.sync()
	if len(e.blocks()) != 2 {
		t.Fatalf("blocks: %v", e.blocks())
	}
	if len(e.state().Egresses[0].Families) != 2 {
		t.Fatalf("%+v", e.state())
	}
}

func TestCollisionTriesNextCandidate(t *testing.T) {
	first := firstCandidate("n1", 512)
	other := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: alloc.BlockName("web", 4, first)},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
			Start: int32(first), End: int32(first + 511), NodeName: "n2", NodeAddress: "fc00::2"},
	}
	e := newEnv(t, append(baseObjs(), other, pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))...)
	e.sync()
	cands := alloc.Candidates(alloc.Config{Min: 1024, Max: 65535, BlockSize: 512}.Blocks(), "n1")
	want := alloc.BlockName("web", 4, cands[1].Start)
	bl := e.blocks()
	if _, ok := bl[want]; !ok || len(bl) != 2 {
		t.Fatalf("want %s in %v", want, bl)
	}
}

func TestCollisionViaAlreadyExistsRace(t *testing.T) {
	// The other node's block is invisible to List (stale cache) but Create fails
	// with AlreadyExists: the agent must move to the next candidate.
	first := firstCandidate("n1", 512)
	other := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: alloc.BlockName("web", 4, first)},
		Spec:       egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, NodeName: "n2"},
	}
	objs := append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))
	e := newEnv(t, objs...)
	e.r.Client = &hidingClient{Client: e.c, hide: other}
	if err := e.c.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.blocks()) != 2 {
		t.Fatalf("blocks: %v", e.blocks())
	}
}

// hidingClient hides one PortBlock from List results.
type hidingClient struct {
	client.Client
	hide *egressv1.PortBlock
}

func (h *hidingClient) List(ctx context.Context, l client.ObjectList, opts ...client.ListOption) error {
	if err := h.Client.List(ctx, l, opts...); err != nil {
		return err
	}
	if pl, ok := l.(*egressv1.PortBlockList); ok {
		var keep []egressv1.PortBlock
		for _, b := range pl.Items {
			if b.Name != h.hide.Name {
				keep = append(keep, b)
			}
		}
		pl.Items = keep
	}
	return nil
}

func TestGrowthShrinkAndRelease(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))...)
	ip := netip.MustParseAddr("172.18.0.200")
	e.sync()
	var firstStart int
	for _, b := range e.blocks() {
		firstStart = int(b.Spec.Start)
	}
	r1 := ar(uint16(firstStart), uint16(firstStart+511))

	// Below threshold: nothing happens.
	e.dp.SetUsage(ip, r1, 300)
	e.sync()
	if len(e.blocks()) != 1 {
		t.Fatal("grew too early")
	}
	// Above threshold: second block (only one step per sync).
	e.dp.SetUsage(ip, r1, 400)
	e.sync()
	e.sync()
	if len(e.blocks()) != 2 {
		t.Fatalf("want 2 blocks, got %d", len(e.blocks()))
	}
	if got := e.state().Egresses[0].Families[0].ActiveBlocks; len(got) != 2 {
		t.Fatalf("active: %v", got)
	}

	// Load drops: the least-used block is drained.
	e.dp.SetUsage(ip, r1, 20)
	e.sync()
	var drainName string
	for n, b := range e.blocks() {
		if b.Status.State == egressv1.BlockDraining {
			drainName = n
			if b.Status.DrainingSince == nil {
				t.Fatal("drainingSince not set")
			}
		}
	}
	if drainName == "" {
		t.Fatal("no block draining")
	}
	fs := e.state().Egresses[0].Families[0]
	if len(fs.ActiveBlocks) != 1 || len(fs.DrainingBlocks) != 1 {
		t.Fatalf("state active=%v draining=%v", fs.ActiveBlocks, fs.DrainingBlocks)
	}

	// Within grace: kept.
	e.clk = e.clk.Add(30 * time.Second)
	e.sync()
	if _, ok := e.blocks()[drainName]; !ok {
		t.Fatal("deleted inside grace")
	}
	// Grace over but still used: kept.
	e.clk = e.clk.Add(40 * time.Second)
	d := e.blocks()[drainName]
	e.dp.SetUsage(ip, ar(uint16(d.Spec.Start), uint16(d.Spec.End)), 3)
	e.sync()
	if _, ok := e.blocks()[drainName]; !ok {
		t.Fatal("deleted while in use")
	}
	// Idle: released.
	e.dp.SetUsage(ip, ar(uint16(d.Spec.Start), uint16(d.Spec.End)), 0)
	e.sync()
	if _, ok := e.blocks()[drainName]; ok {
		t.Fatal("not released")
	}
	fs = e.state().Egresses[0].Families[0]
	if len(fs.ActiveBlocks) != 1 || len(fs.DrainingBlocks) != 0 {
		t.Fatalf("state after release: %+v", fs)
	}
}

func TestPodsGoneDrainsThenReleasesAll(t *testing.T) {
	p := pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"})
	e := newEnv(t, append(baseObjs(), p)...)
	e.sync()
	if len(e.blocks()) != 1 {
		t.Fatal("setup")
	}
	if err := e.c.Delete(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	e.sync()
	for _, b := range e.blocks() {
		if b.Status.State != egressv1.BlockDraining {
			t.Fatalf("expected draining: %+v", b.Status)
		}
	}
	fs := e.state().Egresses[0].Families[0]
	if len(fs.ActiveBlocks) != 0 || len(fs.DrainingBlocks) != 1 || len(fs.LocalPodIPs) != 0 {
		t.Fatalf("%+v", fs)
	}
	e.clk = e.clk.Add(61 * time.Second)
	e.sync()
	if len(e.blocks()) != 0 {
		t.Fatalf("not released: %v", e.blocks())
	}
	if len(e.state().Egresses) != 0 {
		t.Fatalf("egress should vanish from state: %+v", e.state())
	}
}

func TestUsageErrorIsConservative(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))...)
	e.dp.UsageErr = errors.New("conntrack unavailable")
	e.sync()
	e.sync()
	if len(e.blocks()) != 1 {
		t.Fatalf("blocks: %v", e.blocks())
	}
}

func TestIgnoredPods(t *testing.T) {
	web := map[string]string{"app": "web"}
	hn := pod("hostnet", "n1", "10.244.1.7", web)
	hn.Spec.HostNetwork = true
	done := pod("done", "n1", "10.244.1.8", web)
	done.Status.Phase = corev1.PodSucceeded
	failed := pod("failed", "n1", "10.244.1.9", web)
	failed.Status.Phase = corev1.PodFailed
	e := newEnv(t, append(baseObjs(),
		pod("other-node", "n2", "10.244.2.5", web),
		pod("wrong-labels", "n1", "10.244.1.6", map[string]string{"app": "db"}),
		hn, done, failed)...)
	e.sync()
	if len(e.blocks()) != 0 {
		t.Fatalf("claimed for ignored pods: %v", e.blocks())
	}
	if st, ok := e.dp.Last(); !ok || len(st.Egresses) != 0 {
		t.Fatalf("state should be empty: %+v", st)
	}
}

func TestNamespaceSelector(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}
	objs := []client.Object{
		node("n1", "fc00::1", nil), eg,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", Labels: map[string]string{"team": "b"}}},
		pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}),
	}
	e := newEnv(t, objs...)
	e.sync()
	if len(e.blocks()) != 0 {
		t.Fatal("namespace selector ignored")
	}
	var ns corev1.Namespace
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "default"}, &ns)
	ns.Labels["team"] = "a"
	if err := e.c.Update(context.Background(), &ns); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.blocks()) != 1 {
		t.Fatal("namespace match not honored")
	}
}

func TestGatewayStateIncludesRemoteBlocks(t *testing.T) {
	remote := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: "web-v4-2048"},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
			Start: 2048, End: 2559, NodeName: "n2", NodeAddress: "fc00::2"},
		Status: egressv1.PortBlockStatus{State: egressv1.BlockDraining},
	}
	v6 := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: "web-v6-1024"},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv6, EgressIP: "fc00:f853:ccd:e793::200",
			Start: 1024, End: 1535, NodeName: "n3", NodeAddress: "fc00::3"},
	}
	e := newEnv(t, append(baseObjs(), remote, v6)...)
	e.el.leader["web"] = true
	e.sync()
	if len(e.el.wanted) != 1 || e.el.wanted[0] != "web" {
		t.Fatalf("election participation: %v", e.el.wanted)
	}
	st := e.state()
	if len(st.Egresses) != 1 || len(st.Egresses[0].Families) != 2 {
		t.Fatalf("state: %+v", st)
	}
	f4, f6 := st.Egresses[0].Families[0], st.Egresses[0].Families[1]
	if !f4.IsGateway || !f6.IsGateway {
		t.Fatal("not gateway")
	}
	if len(f4.RemoteBlocks) != 1 || f4.RemoteBlocks[0].NodeName != "n2" || f4.RemoteBlocks[0].Range != ar(2048, 2559) ||
		f4.RemoteBlocks[0].NodeAddr != netip.MustParseAddr("fc00::2") {
		t.Fatalf("v4 remote: %+v", f4.RemoteBlocks)
	}
	if len(f6.RemoteBlocks) != 1 || f6.RemoteBlocks[0].NodeName != "n3" {
		t.Fatalf("v6 remote: %+v", f6.RemoteBlocks)
	}
	var eg egressv1.EgressNAT
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &eg); err != nil {
		t.Fatal(err)
	}
	if eg.Status.GatewayNode != "n1" {
		t.Fatalf("gatewayNode=%q", eg.Status.GatewayNode)
	}
	// Losing leadership clears the status and the remote blocks.
	e.el.leader["web"] = false
	e.sync()
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &eg)
	if eg.Status.GatewayNode != "" {
		t.Fatalf("gatewayNode not cleared: %q", eg.Status.GatewayNode)
	}
	if len(e.state().Egresses) != 0 {
		t.Fatalf("non-gateway without pods should have empty state: %+v", e.state())
	}
}

func TestGatewayNodeSelector(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.GatewayNodeSelector = map[string]string{"gw": "true"}
	e := newEnv(t, node("n1", "fc00::1", nil), eg)
	e.sync()
	if len(e.el.wanted) != 0 {
		t.Fatalf("ineligible node must not participate: %v", e.el.wanted)
	}
}

func TestNodeWithoutIPv6DoesNotParticipate(t *testing.T) {
	e := newEnv(t, node("n1", "", nil), egress("web", "172.18.0.200"), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}))
	e.sync()
	if len(e.blocks()) != 0 || e.dp.ApplyCount() != 0 {
		t.Fatal("node without IPv6 must not claim or apply")
	}
	rec := e.r.Recorder.(*record.FakeRecorder)
	select {
	case ev := <-rec.Events:
		if ev == "" {
			t.Fatal("empty event")
		}
	default:
		t.Fatal("no event emitted")
	}
}

func TestRangeExhaustedEmitsEvent(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.PortRange = egressv1.PortRange{Min: 1024, Max: 2047} // two blocks only
	objs := []client.Object{node("n1", "fc00::1", nil), eg, pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"})}
	for _, s := range []int32{1024, 1536} {
		objs = append(objs, &egressv1.PortBlock{
			ObjectMeta: metav1.ObjectMeta{Name: alloc.BlockName("web", 4, int(s))},
			Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
				Start: s, End: s + 511, NodeName: "n2", NodeAddress: "fc00::2"},
		})
	}
	e := newEnv(t, objs...)
	e.sync()
	rec := e.r.Recorder.(*record.FakeRecorder)
	select {
	case ev := <-rec.Events:
		if want := "Warning PortsExhausted"; len(ev) < len(want) || ev[:len(want)] != want {
			t.Fatalf("event %q", ev)
		}
	default:
		t.Fatal("no exhaustion event")
	}
	if len(e.blocks()) != 2 {
		t.Fatal("must not claim")
	}
}

func TestOverlayBridgesStaleCache(t *testing.T) {
	o := newOverlay()
	b := egressv1.PortBlock{ObjectMeta: metav1.ObjectMeta{Name: "x"}, Spec: egressv1.PortBlockSpec{Start: 1}}
	o.created(b, t0)
	if got := o.apply(nil, t0.Add(time.Second)); len(got) != 1 {
		t.Fatal("created block must appear while cache is stale")
	}
	// Cache catches up -> entry dropped.
	if got := o.apply([]egressv1.PortBlock{b}, t0.Add(2*time.Second)); len(got) != 1 || len(o.entries) != 0 {
		t.Fatalf("entries=%d", len(o.entries))
	}
	// Delete is remembered until the cache drops it.
	o.deleted("x", t0)
	if got := o.apply([]egressv1.PortBlock{b}, t0.Add(time.Second)); len(got) != 0 {
		t.Fatal("deleted block must be hidden")
	}
	if got := o.apply(nil, t0.Add(2*time.Second)); len(got) != 0 || len(o.entries) != 0 {
		t.Fatal("entry should be gone")
	}
	// Status updates are overlaid, and expire.
	nb := *b.DeepCopy()
	nb.Status.State = egressv1.BlockDraining
	o.updated(nb, t0)
	got := o.apply([]egressv1.PortBlock{b}, t0.Add(time.Second))
	if got[0].Status.State != egressv1.BlockDraining {
		t.Fatal("status overlay")
	}
	got = o.apply([]egressv1.PortBlock{b}, t0.Add(overlayTTL+time.Second))
	if got[0].Status.State == egressv1.BlockDraining {
		t.Fatal("overlay must expire")
	}
}

var _ = coordv1.Lease{}

// The tunnel endpoint is the node's first InternalIP, or its first one of
// the family --tunnel-family names.
func TestNodeTunnelAddr(t *testing.T) {
	n := node("n1", "fc00::1", nil)
	n.Status.Addresses = append([]corev1.NodeAddress{{Type: corev1.NodeExternalIP, Address: "203.0.113.9"},
		{Type: corev1.NodeInternalIP, Address: "fe80::1"}}, n.Status.Addresses...)
	for fam, want := range map[int]string{0: "192.168.0.1", 4: "192.168.0.1", 6: "fc00::1"} {
		if got, ok := nodeTunnelAddr(n, fam); !ok || got.String() != want {
			t.Errorf("family %d: got %v %v, want %s", fam, got, ok, want)
		}
	}
	n.Status.Addresses = n.Status.Addresses[:3] // no IPv6 InternalIP but the link-local one
	if got, ok := nodeTunnelAddr(n, 6); ok {
		t.Errorf("IPv6 on a node without one: %v", got)
	}
}

func TestNodeInternalIPsExcluded(t *testing.T) {
	other := node("n2", "fc00::2", nil)
	other.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.0.2"},
		{Type: corev1.NodeInternalIP, Address: "fc00::2"}, {Type: corev1.NodeExternalIP, Address: "203.0.113.9"}}
	e := newEnv(t, append(baseObjs(), other, pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}),
		pod("p1v6", "n1", "fd00::5", map[string]string{"app": "web"}))...)
	e.sync()
	fs := e.state().Egresses[0].Families
	if len(fs) != 2 {
		t.Fatalf("families: %+v", fs)
	}
	want4 := []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16"), netip.MustParsePrefix("192.168.0.1/32"), netip.MustParsePrefix("192.168.0.2/32")}
	want6 := []netip.Prefix{netip.MustParsePrefix("fc00::2/128"), netip.MustParsePrefix("fc00:f853:ccd:e793:0:242:ac12:3/128"), netip.MustParsePrefix("fd00::/48")}
	if fmt.Sprint(fs[0].ExcludedCIDRs) != fmt.Sprint(want4) {
		t.Fatalf("v4 excluded: %v want %v", fs[0].ExcludedCIDRs, want4)
	}
	if fmt.Sprint(fs[1].ExcludedCIDRs) != fmt.Sprint(want6) {
		t.Fatalf("v6 excluded: %v want %v", fs[1].ExcludedCIDRs, want6)
	}
}

func TestDestinationsDefaultsAndFamilySplit(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}),
		pod("p1v6", "n1", "fd00::5", map[string]string{"app": "web"}))...)
	e.sync()
	fs := e.state().Egresses[0].Families
	// nil spec fields behave like the CRD defaults
	if fmt.Sprint(fs[0].Destinations) != "[0.0.0.0/0]" || fmt.Sprint(fs[1].Destinations) != "[::/0]" {
		t.Fatalf("destinations: %v %v", fs[0].Destinations, fs[1].Destinations)
	}
	if fmt.Sprint(fs[0].BypassCIDRs) != "[10.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16]" ||
		fmt.Sprint(fs[1].BypassCIDRs) != "[fc00::/7 fe80::/10]" {
		t.Fatalf("bypass: %v %v", fs[0].BypassCIDRs, fs[1].BypassCIDRs)
	}
}

func TestDestinationEditsDoNotTouchBlocks(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", map[string]string{"app": "web"}),
		pod("p1v6", "n1", "fd00::5", map[string]string{"app": "web"}))...)
	e.sync()
	before := e.blocks()
	applies := e.dp.ApplyCount()
	ctx := context.Background()
	var en egressv1.EgressNAT
	if err := e.c.Get(ctx, client.ObjectKey{Name: "web"}, &en); err != nil {
		t.Fatal(err)
	}
	// explicit empty bypass list, a destination of each family and a /24 with host bits
	en.Spec.BypassCIDRs = []string{}
	en.Spec.Destinations = []string{"198.51.100.7/24", "2001:db8::/32"}
	en.Spec.ExcludedCIDRs = append(en.Spec.ExcludedCIDRs, "203.0.113.0/24")
	if err := e.c.Update(ctx, &en); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if e.dp.ApplyCount() != applies+1 {
		t.Fatalf("an edit must be applied immediately: %d -> %d", applies, e.dp.ApplyCount())
	}
	fs := e.state().Egresses[0].Families
	if len(fs[0].BypassCIDRs) != 0 || len(fs[1].BypassCIDRs) != 0 {
		t.Fatalf("explicit empty bypass must stay empty: %v %v", fs[0].BypassCIDRs, fs[1].BypassCIDRs)
	}
	if fmt.Sprint(fs[0].Destinations) != "[198.51.100.0/24]" || fmt.Sprint(fs[1].Destinations) != "[2001:db8::/32]" {
		t.Fatalf("destinations: %v %v", fs[0].Destinations, fs[1].Destinations)
	}
	if len(fs[0].ExcludedCIDRs) != 3 {
		t.Fatalf("excluded: %v", fs[0].ExcludedCIDRs)
	}
	after := e.blocks()
	if len(after) != len(before) {
		t.Fatalf("blocks changed: %v -> %v", before, after)
	}
	for n, b := range before {
		if after[n].UID != b.UID || after[n].ResourceVersion != b.ResourceVersion {
			t.Fatalf("block %s was touched", n)
		}
	}
	// an invalid destination makes the egress invalid: skipped, blocks kept
	en.Spec.Destinations = []string{"not-a-cidr"}
	if err := e.c.Update(ctx, &en); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(e.state().Egresses) != 0 || len(e.blocks()) != len(before) {
		t.Fatalf("invalid spec: state %+v blocks %d", e.state(), len(e.blocks()))
	}
}

// Announce mode Service: no election; an eligible node steers every family
// whose egress IP the load-balancer implementation assigned (and nothing
// else), keeps steering for SteerGrace after it stops being eligible, and
// clears a gatewayNode left over from Builtin mode.
func TestServiceModeSteering(t *testing.T) {
	remote := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: "web-v4-2048"},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
			Start: 2048, End: 2559, NodeName: "n2", NodeAddress: "fc00::2"},
	}
	eg := egress("web", "172.18.0.200", "fc00:f853:ccd:e793::200")
	eg.Spec.GatewayNodeSelector = map[string]string{"gw": "true"}
	eg.Spec.Announce = &egressv1.Announce{Mode: egressv1.AnnounceService}
	eg.Status.GatewayNode = "n1" // left over from Builtin
	eg.Status.LoadBalancer = &egressv1.LoadBalancerStatus{Service: "berth-system/berth-web", IngressIPs: []string{"172.18.0.200", "172.18.0.99"}}
	objs := baseObjs()
	objs[2] = eg
	e := newEnv(t, append(objs, remote)...)
	e.el.leader["web"] = true // must be ignored
	e.sync()
	if len(e.el.wanted) != 0 {
		t.Fatalf("Service mode must not take part in the election: %v", e.el.wanted)
	}
	st := e.state()
	if len(st.Egresses) != 1 || len(st.Egresses[0].Families) != 1 {
		t.Fatalf("only the assigned IPv4 egress IP is steered: %+v", st)
	}
	f4 := st.Egresses[0].Families[0]
	if f4.Family != 4 || !f4.IsGateway || !f4.ServiceMode || len(f4.RemoteBlocks) != 1 {
		t.Fatalf("v4: %+v", f4)
	}
	var got egressv1.EgressNAT
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &got)
	if got.Status.GatewayNode != "" {
		t.Fatalf("gatewayNode not cleared: %q", got.Status.GatewayNode)
	}
	// both assigned
	got.Status.LoadBalancer.IngressIPs = []string{"fc00:f853:ccd:e793::200", "172.18.0.200"}
	if err := e.c.Status().Update(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if fs := e.state().Egresses[0].Families; len(fs) != 2 || !fs[1].IsGateway || !fs[1].ServiceMode {
		t.Fatalf("both families: %+v", fs)
	}
	// no longer eligible: steering continues during the grace period, then stops
	var n corev1.Node
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "n1"}, &n)
	n.Labels = nil
	if err := e.c.Update(context.Background(), &n); err != nil {
		t.Fatal(err)
	}
	e.clk = e.clk.Add(5 * time.Second)
	e.sync()
	if fs := e.state().Egresses; len(fs) != 1 || !fs[0].Families[0].IsGateway {
		t.Fatalf("grace: %+v", fs)
	}
	e.clk = e.clk.Add(e.r.Cfg.SteerGrace)
	e.sync()
	if fs := e.state().Egresses; len(fs) != 0 {
		t.Fatalf("after the grace period: %+v", fs)
	}
}

// The agent reports the Service-mode egresses it steers on its own pod, on
// change only, and removes the annotation when it steers none.
func TestServiceModeReportsSteeringOnPod(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.Announce = &egressv1.Announce{Mode: egressv1.AnnounceService}
	eg.Status.LoadBalancer = &egressv1.LoadBalancerStatus{IngressIPs: []string{"172.18.0.200"}}
	self := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "berth-agent-x", Namespace: "berth-system"}}
	e := newEnv(t, node("n1", "fc00::1", nil), eg, self)
	e.r.Cfg.PodName = "berth-agent-x"
	e.r.Cfg.SteerGrace = 0
	e.sync()
	get := func() (string, bool) {
		var p corev1.Pod
		if err := e.c.Get(context.Background(), client.ObjectKeyFromObject(self), &p); err != nil {
			t.Fatal(err)
		}
		v, ok := p.Annotations[egressv1.AnnotationSteering]
		return v, ok
	}
	if v, _ := get(); v != "web" {
		t.Fatalf("annotation %q", v)
	}
	// not assigned (yet): still reported (kube-vip assigns only after a node
	// with a ready endpoint announced), but not steered
	var cur egressv1.EgressNAT
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &cur)
	cur.Status.LoadBalancer.IngressIPs = nil
	_ = e.c.Status().Update(context.Background(), &cur)
	e.clk = e.clk.Add(time.Second)
	e.sync()
	if v, _ := get(); v != "web" || len(e.state().Egresses) != 0 {
		t.Fatalf("unassigned: annotation %q, state %+v", v, e.state())
	}
	// no longer eligible -> annotation removed
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &cur)
	cur.Spec.GatewayNodeSelector = map[string]string{"gw": "true"}
	_ = e.c.Update(context.Background(), &cur)
	e.sync()
	if v, ok := get(); ok {
		t.Fatalf("annotation must be removed, is %q", v)
	}
}
