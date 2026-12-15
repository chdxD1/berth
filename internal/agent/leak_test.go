// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/dataplane"
)

var web = map[string]string{"app": "web"}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func famState(t *testing.T, st dataplane.State, egress string, fam int) dataplane.FamilyState {
	t.Helper()
	for _, e := range st.Egresses {
		if e.Name != egress {
			continue
		}
		for _, f := range e.Families {
			if f.Family == fam {
				return f
			}
		}
	}
	t.Fatalf("no %s/v%d in %+v", egress, fam, st)
	return dataplane.FamilyState{}
}

// A selected pod bound to the node but without an address yet (sandbox not
// created) already makes the agent claim a block per family of the egress.
func TestBoundPodClaimsBeforeItHasAnAddress(t *testing.T) {
	p := pod("p1", "n1", "", web)
	p.Status = corev1.PodStatus{Phase: corev1.PodPending}
	e := newEnv(t, append(baseObjs(), p)...)
	e.sync()
	if len(e.blocks()) != 2 {
		t.Fatalf("want a v4 and a v6 block before the pod has an address: %v", e.blocks())
	}
	f := famState(t, e.state(), "web", 4)
	if len(f.ActiveBlocks) != 1 || len(f.LocalPodIPs) != 0 || f.OnUnavailable != dataplane.UnavailableDrop {
		t.Fatalf("%+v", f)
	}
	// Pending with an address (sandbox up, containers starting): used at once.
	var cur corev1.Pod
	_ = e.c.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "p1"}, &cur)
	cur.Status.PodIPs = []corev1.PodIP{{IP: "10.244.1.5"}}
	if err := e.c.Status().Update(context.Background(), &cur); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if f := famState(t, e.state(), "web", 4); len(f.LocalPodIPs) != 1 || f.LocalPodIPs[0] != ip("10.244.1.5") {
		t.Fatalf("pending pod's address not used: %+v", f)
	}
}

func TestOnUnavailableIsPassedThrough(t *testing.T) {
	for _, c := range []struct {
		api egressv1.OnUnavailable
		dp  dataplane.UnavailablePolicy
	}{{"", dataplane.UnavailableDrop}, {egressv1.OnUnavailableDrop, dataplane.UnavailableDrop},
		{egressv1.OnUnavailableHold, dataplane.UnavailableHold}, {egressv1.OnUnavailableAllow, dataplane.UnavailableAllow}} {
		eg := egress("web", "172.18.0.200")
		eg.Spec.OnUnavailable = c.api
		e := newEnv(t, node("n1", "fc00:f853:ccd:e793:0:242:ac12:3", nil), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
			eg, pod("p1", "n1", "10.244.1.5", web))
		e.sync()
		if f := famState(t, e.state(), "web", 4); f.OnUnavailable != c.dp {
			t.Errorf("%q -> %q, want %q", c.api, f.OnUnavailable, c.dp)
		}
	}
	eg := egress("web", "172.18.0.200")
	eg.Spec.OnUnavailable = "Sometimes"
	if eg.Spec.Validate() == nil {
		t.Fatal("invalid onUnavailable must not validate")
	}
}

// API write failures (claim) must not keep a new pod out of the dataplane:
// the pod is covered by its egress' guard (Drop) right away.
func TestClaimFailureStillAppliesThePod(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	e.r.Client = interceptor.NewClient(e.c.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return errors.New("apiserver unreachable")
		},
	})
	if _, err := e.r.Reconcile(context.Background(), syncKey); err == nil {
		t.Fatal("the API error must still be reported (retry)")
	}
	f := famState(t, e.state(), "web", 4)
	if len(f.LocalPodIPs) != 1 || len(f.ActiveBlocks) != 0 || f.OnUnavailable != dataplane.UnavailableDrop {
		t.Fatalf("pod must be applied without a block: %+v", f)
	}
}

func regEnv(t *testing.T, objs ...client.Object) (*env, *cni.Registry) {
	e := newEnv(t, objs...)
	reg, errs := cni.OpenRegistry(t.TempDir())
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	reg.Now = func() time.Time { return e.clk }
	e.r.Registry = reg
	return e, reg
}

// The CNI registration's address is used before the pod status has one, the
// informer not knowing the pod yet is fine, and a DEL removes the address
// although the (stale) status still lists it.
func TestRegistryAddressesAndTombstones(t *testing.T) {
	e, reg := regEnv(t, baseObjs()...)
	seq, err := reg.Add(cni.Registration{ContainerID: "c1", Namespace: "default", Name: "p1", UID: "u1",
		IPs: []netip.Addr{ip("10.244.1.5"), ip("fd00:10::5")}, Labels: web, NSLabels: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	e.sync()
	st, err := e.r.WaitSynced(context.Background(), seq)
	if err != nil {
		t.Fatal(err)
	}
	if f := famState(t, st, "web", 4); len(f.LocalPodIPs) != 1 || f.LocalPodIPs[0] != ip("10.244.1.5") {
		t.Fatalf("registry-only pod: %+v", f)
	}
	if f := famState(t, st, "web", 6); len(f.LocalPodIPs) != 1 {
		t.Fatalf("v6: %+v", f)
	}
	// informer catches up: same pod (UID u1), status without addresses yet
	p := pod("p1", "n1", "", web)
	p.UID = types.UID("u1")
	p.Status = corev1.PodStatus{Phase: corev1.PodPending}
	if err := e.c.Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if f := famState(t, e.state(), "web", 4); len(f.LocalPodIPs) != 1 {
		t.Fatalf("registry address must still be used: %+v", f)
	}
	// status gets the address, then CNI DEL: the stale status must not count
	p.Status.PodIPs = []corev1.PodIP{{IP: "10.244.1.5"}}
	p.Status.Phase = corev1.PodRunning
	_ = e.c.Status().Update(context.Background(), p)
	_, _, seq = reg.Delete("c1")
	e.sync()
	st, _ = e.r.WaitSynced(context.Background(), seq)
	for _, eg := range st.Egresses {
		for _, f := range eg.Families {
			if len(f.LocalPodIPs) != 0 {
				t.Fatalf("deleted sandbox still in the dataplane: %+v", f)
			}
		}
	}
	// the pod is gone from the API: its address flows NATed to our EIPs are flushed
	if len(e.dp.EgressFlush) != 2 {
		t.Fatalf("conntrack flush for the removed addresses: %v", e.dp.EgressFlush)
	}
	// unknown-to-the-informer registration expires after registryGrace
	_, _ = reg.Add(cni.Registration{ContainerID: "c2", Namespace: "default", Name: "ghost", UID: "u2", IPs: []netip.Addr{ip("10.244.1.77")}, Labels: web})
	e.clk = e.clk.Add(registryGrace + time.Second)
	e.sync()
	for _, f := range e.state().Egresses[0].Families {
		for _, a := range f.LocalPodIPs {
			if a == ip("10.244.1.77") {
				t.Fatal("stale registration used")
			}
		}
	}
}

func TestLeakedFlowsOfNewYoungPodsAreChecked(t *testing.T) {
	p := pod("p1", "n1", "10.244.1.5", web)
	p.CreationTimestamp = metav1.NewTime(t0.Add(-10 * time.Second))
	old := pod("p0", "n1", "10.244.1.4", web)
	old.CreationTimestamp = metav1.NewTime(t0.Add(-time.Hour))
	e := newEnv(t, append(baseObjs(), p, old)...)
	e.sync()
	if len(e.dp.Leaked) != 1 || e.dp.Leaked[0] != ip("10.244.1.5") {
		t.Fatalf("only the young pod's new address: %v", e.dp.Leaked)
	}
	e.clk = e.clk.Add(61 * time.Second)
	e.sync()
	if len(e.dp.Leaked) != 1 {
		t.Fatalf("not again for known addresses: %v", e.dp.Leaked)
	}
}

func TestGuardCountersBecomeEvents(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	name := dataplane.CounterName(dataplane.CounterDrop, 4, "web")
	e.dp.SetCounter(name, 5)
	e.sync() // baseline
	e.dp.SetCounter(name, 12)
	e.clk = e.clk.Add(time.Second)
	e.sync()
	rec := e.r.Recorder.(*record.FakeRecorder)
	got := ""
	for len(rec.Events) > 0 {
		if ev := <-rec.Events; len(ev) > 0 && containsStr(ev, "LeakGuardDrop") {
			got = ev
		}
	}
	if !containsStr(got, "dropped 7 IPv4 packets") || !containsStr(got, "(12 in total)") {
		t.Fatalf("event %q", got)
	}
	// rate limited: another increase within a minute -> no event
	e.dp.SetCounter(name, 20)
	e.clk = e.clk.Add(time.Second)
	e.sync()
	for len(rec.Events) > 0 {
		if ev := <-rec.Events; containsStr(ev, "LeakGuardDrop") {
			t.Fatalf("not rate limited: %q", ev)
		}
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestWaitSyncedTimesOut(t *testing.T) {
	e, reg := regEnv(t, baseObjs()...)
	seq, _ := reg.Add(cni.Registration{ContainerID: "c1", Namespace: "default", Name: "p1", UID: "u1", IPs: []netip.Addr{ip("10.244.1.5")}, Labels: web})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.r.WaitSynced(ctx, seq); err == nil {
		t.Fatal("no sync happened: must time out")
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.r.WaitSynced(context.Background(), seq)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	e.sync()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sync did not release the waiter")
	}
}

// PortsExhausted is rate limited (client-go's spam filter would otherwise eat
// the egress' LeakGuardDrop events), and guard counters are observed even
// when the Apply fails.
func TestExhaustionEventsAreRateLimitedAndCountersSurviveApplyErrors(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.PortRange = egressv1.PortRange{Min: 60000, Max: 60010} // smaller than one block
	e := newEnv(t, node("n1", "fc00:f853:ccd:e793:0:242:ac12:3", nil), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}},
		eg, pod("p1", "n1", "10.244.1.5", web))
	rec := e.r.Recorder.(*record.FakeRecorder)
	count := func(reason string) int {
		n := 0
		for len(rec.Events) > 0 {
			if containsStr(<-rec.Events, reason) {
				n++
			}
		}
		return n
	}
	for i := 0; i < 6; i++ {
		e.sync()
		e.clk = e.clk.Add(5 * time.Second)
	}
	if n := count("PortsExhausted"); n != 1 {
		t.Fatalf("PortsExhausted events in 30 s: %d, want 1", n)
	}
	e.clk = e.clk.Add(time.Minute)
	e.sync()
	if n := count("PortsExhausted"); n != 1 {
		t.Fatalf("after a minute: %d, want 1", n)
	}
	name := dataplane.CounterName(dataplane.CounterDrop, 4, "web")
	e.dp.SetCounter(name, 10)
	e.dp.ApplyErr = errors.New("nft: busy")
	e.clk = e.clk.Add(61 * time.Second) // forces an Apply (resync)
	if _, err := e.r.Reconcile(context.Background(), syncKey); err == nil {
		t.Fatal("apply error expected")
	}
	if n := count("LeakGuardDrop"); n != 1 {
		t.Fatalf("LeakGuardDrop although the Apply failed: %d, want 1", n)
	}
}

func TestRemovedDestinationFlushesItsNATedFlows(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	type probe struct {
		eip   netip.Addr
		stale func(src, dst netip.Addr) bool
	}
	var probes []probe
	e.dp.StaleProbe = func(eip netip.Addr, stale func(src, dst netip.Addr) bool) { probes = append(probes, probe{eip, stale}) }
	e.sync()
	first := len(probes) // agent start: one sweep per egress IP
	if first == 0 {
		t.Fatal("no sweep after the first apply")
	}
	for _, p := range probes {
		if p.eip.Is4() && p.stale(ip("10.244.1.5"), ip("8.8.8.8")) {
			t.Fatal("a covered destination is not stale")
		}
	}
	e.clk = e.clk.Add(time.Second)
	e.sync()
	if len(probes) != first {
		t.Fatalf("no sweep without a change: %d -> %d", first, len(probes))
	}
	var eg egressv1.EgressNAT
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &eg); err != nil {
		t.Fatal(err)
	}
	eg.Spec.Destinations = []string{"9.0.0.0/8"}
	if err := e.c.Update(context.Background(), &eg); err != nil {
		t.Fatal(err)
	}
	e.sync()
	if len(probes) == first {
		t.Fatal("no sweep after the destination change")
	}
	var v4 *probe
	for i := first; i < len(probes); i++ {
		if probes[i].eip.Is4() {
			v4 = &probes[i]
		}
	}
	if v4 == nil {
		t.Fatal("no IPv4 sweep")
	}
	if !v4.stale(ip("10.244.1.5"), ip("8.8.8.8")) {
		t.Fatal("flow to the removed destination must be stale")
	}
	if v4.stale(ip("10.244.1.5"), ip("9.1.2.3")) {
		t.Fatal("flow to a remaining destination must stay")
	}
	if v4.stale(ip("10.244.9.9"), ip("8.8.8.8")) {
		t.Fatal("flows of addresses that are not selected pods of this node are left alone")
	}
}
