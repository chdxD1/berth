package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	egressv1 "github.com/srv6-nat/srv6-nat/api/v1alpha1"
	"github.com/srv6-nat/srv6-nat/internal/alloc"
)

// mreg registers the reconciler's metrics in a fresh registry and offers
// lookups by metric name and labels ("k=v" pairs, all must match).
type mreg struct {
	t   *testing.T
	reg *prometheus.Registry
}

func metricsOf(t *testing.T, e *env) *mreg {
	t.Helper()
	e.r.init()
	reg := prometheus.NewPedanticRegistry() // also checks descriptors against what Collect emits
	if err := e.r.M.register(reg); err != nil {
		t.Fatal(err)
	}
	return &mreg{t, reg}
}

func labelsMatch(m *dto.Metric, want map[string]string) bool {
	got := map[string]string{}
	for _, l := range m.Label {
		got[l.GetName()] = l.GetValue()
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func (m *mreg) series(name string, kv ...string) []*dto.Metric {
	m.t.Helper()
	want := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		want[kv[i]] = kv[i+1]
	}
	fams, err := m.reg.Gather()
	if err != nil {
		m.t.Fatal(err)
	}
	var out []*dto.Metric
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
		for _, s := range f.Metric {
			if labelsMatch(s, want) {
				out = append(out, s)
			}
		}
	}
	return out
}

// val returns the value of the single matching series (ok=false: none).
func (m *mreg) val(name string, kv ...string) (float64, bool) {
	m.t.Helper()
	s := m.series(name, kv...)
	switch len(s) {
	case 0:
		return 0, false
	case 1:
		if s[0].Gauge != nil {
			return s[0].Gauge.GetValue(), true
		}
		return s[0].Counter.GetValue(), true
	}
	m.t.Fatalf("%s %v: %d series, want one", name, kv, len(s))
	return 0, false
}

func (m *mreg) want(name string, want float64, kv ...string) {
	m.t.Helper()
	got, ok := m.val(name, kv...)
	if !ok || got != want {
		m.t.Fatalf("%s%v = %v (present %v), want %v", name, kv, got, ok, want)
	}
}

func (m *mreg) absent(name string, kv ...string) {
	m.t.Helper()
	if s := m.series(name, kv...); len(s) != 0 {
		m.t.Fatalf("%s%v: %d series, want none", name, kv, len(s))
	}
}

// anySeriesOf counts the series of every metric of the registry (and of the
// given global collectors) that carry label egress=name.
func (m *mreg) egressSeries(name string, extra ...prometheus.Collector) int {
	m.t.Helper()
	n := 0
	fams, err := m.reg.Gather()
	if err != nil {
		m.t.Fatal(err)
	}
	for _, f := range fams {
		for _, s := range f.Metric {
			if labelsMatch(s, map[string]string{"egress": name}) {
				n++
			}
		}
	}
	for _, c := range extra {
		ch := make(chan prometheus.Metric, 64)
		go func() { c.Collect(ch); close(ch) }()
		for pm := range ch {
			var d dto.Metric
			_ = pm.Write(&d)
			if labelsMatch(&d, map[string]string{"egress": name}) {
				n++
			}
		}
	}
	return n
}

func TestMetricsFirstClaim(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	m := metricsOf(t, e)
	m.absent("srv6nat_node_blocks") // nothing synced yet
	e.sync()

	m.want("srv6nat_block_claims_total", 0, "egress", "web", "family", "IPv6", "result", "claimed") // the pod has no IPv6 address
	m.want("srv6nat_node_blocks", 0, "egress", "web", "family", "IPv6", "state", "active")
	for _, f := range []string{"IPv4"} {
		m.want("srv6nat_block_claims_total", 1, "egress", "web", "family", f, "result", "claimed")
		m.want("srv6nat_block_claims_total", 0, "egress", "web", "family", f, "result", "collision")
		m.want("srv6nat_block_claims_total", 0, "egress", "web", "family", f, "result", "exhausted")
		m.want("srv6nat_block_claims_total", 0, "egress", "web", "family", f, "result", "error")
		m.want("srv6nat_node_blocks", 1, "egress", "web", "family", f, "state", "active")
		m.want("srv6nat_node_blocks", 0, "egress", "web", "family", f, "state", "draining")
		m.want("srv6nat_node_port_capacity", 512, "egress", "web", "family", f)
		m.want("srv6nat_node_ports_in_use", 0, "egress", "web", "family", f)
		m.want("srv6nat_node_port_utilization_ratio", 0, "egress", "web", "family", f)
		m.want("srv6nat_block_releases_total", 0, "egress", "web", "family", f)
	}
	m.want("srv6nat_node_selected_pods", 1, "egress", "web", "family", "IPv4")
	m.want("srv6nat_node_selected_pods", 0, "egress", "web", "family", "IPv6")
	start := firstCandidate("n1", 512)
	sl := fmtInt(start)
	m.want("srv6nat_node_block_capacity_ports", 512, "egress", "web", "family", "IPv4", "block", sl)
	m.want("srv6nat_node_block_ports_in_use", 0, "egress", "web", "family", "IPv4", "block", sl)
	m.want("srv6nat_node_grow_threshold_ratio", 0.7)
	m.want("srv6nat_node_shrink_threshold_ratio", 0.3)
	m.want("srv6nat_node_is_gateway", 0, "egress", "web")
	m.want("srv6nat_conntrack_usage_errors_total", 0, "egress", "web", "family", "IPv4")
	m.want("srv6nat_gateway_remote_blocks", 0, "egress", "web", "family", "IPv4")
	// the first sync owned no block when it sampled; the second one samples
	m.absent("srv6nat_conntrack_usage_last_success_timestamp_seconds", "egress", "web", "family", "IPv4")
	e.clk = e.clk.Add(10 * time.Second)
	e.sync()
	m.want("srv6nat_conntrack_usage_last_success_timestamp_seconds", float64(e.clk.Unix()), "egress", "web", "family", "IPv4")
	m.want("srv6nat_dataplane_apply_last_success_timestamp_seconds", float64(t0.Unix()))
	if got := testutil.CollectAndCount(e.r.M.applyDuration); got != 1 {
		t.Fatalf("apply duration histogram: %d", got)
	}
	if h := m.series("srv6nat_dataplane_apply_duration_seconds"); len(h) != 1 || h[0].Histogram.GetSampleCount() != 1 { // the second sync changed nothing: no apply
		t.Fatalf("apply duration observations: %v", h)
	}
	m.want("srv6nat_dataplane_apply_errors_total", 0)
}

func fmtInt(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestMetricsCollisionCounted(t *testing.T) {
	first := firstCandidate("n1", 512)
	other := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: alloc.BlockName("web", 4, first)},
		Spec:       egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, NodeName: "n2"},
	}
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	e.r.Client = &hidingClient{Client: e.c, hide: other} // stale cache: Create hits AlreadyExists
	if err := e.c.Create(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	m := metricsOf(t, e)
	e.sync()
	m.want("srv6nat_block_claims_total", 1, "egress", "web", "family", "IPv4", "result", "collision")
	m.want("srv6nat_block_claims_total", 1, "egress", "web", "family", "IPv4", "result", "claimed")
	m.want("srv6nat_block_claims_total", 0, "egress", "web", "family", "IPv6", "result", "collision")
}

func TestMetricsExhaustedAndCreateError(t *testing.T) {
	eg := egress("web", "172.18.0.200")
	eg.Spec.PortRange = egressv1.PortRange{Min: 1024, Max: 2047}
	objs := []client.Object{node("n1", "fc00::1", nil), eg, pod("p1", "n1", "10.244.1.5", web)}
	for _, s := range []int32{1024, 1536} {
		objs = append(objs, &egressv1.PortBlock{
			ObjectMeta: metav1.ObjectMeta{Name: alloc.BlockName("web", 4, int(s))},
			Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
				Start: s, End: s + 511, NodeName: "n2", NodeSID: "fd5e:6e61:74::2", NodeAddress: "fc00::2"},
		})
	}
	e := newEnv(t, objs...)
	m := metricsOf(t, e)
	e.sync()
	m.want("srv6nat_block_claims_total", 1, "egress", "web", "family", "IPv4", "result", "exhausted")
	m.want("srv6nat_node_blocks", 0, "egress", "web", "family", "IPv4", "state", "active")
	m.want("srv6nat_node_port_capacity", 0, "egress", "web", "family", "IPv4")
	m.absent("srv6nat_node_port_utilization_ratio", "egress", "web") // no active block: no ratio, "zero active blocks" alert uses blocks+pods
	m.want("srv6nat_node_selected_pods", 1, "egress", "web", "family", "IPv4")

	// an API error on Create
	e2 := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	e2.r.Client = interceptor.NewClient(e2.c.(client.WithWatch), interceptor.Funcs{Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
		return errors.New("boom")
	}})
	m2 := metricsOf(t, e2)
	if _, err := e2.r.Reconcile(context.Background(), reconcile.Request{}); err == nil {
		t.Fatal("want the create error")
	}
	m2.want("srv6nat_block_claims_total", 1, "egress", "web", "family", "IPv4", "result", "error")
	m2.want("srv6nat_block_claims_total", 0, "egress", "web", "family", "IPv4", "result", "claimed")
}

func TestMetricsGrowthDrainRelease(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	m := metricsOf(t, e)
	e.sync()
	var s1 int
	for _, b := range e.blocks() {
		if b.Spec.Family == egressv1.FamilyIPv4 {
			s1 = int(b.Spec.Start)
		}
	}
	r1 := ar(uint16(s1), uint16(s1+511))
	v4 := []string{"egress", "web", "family", "IPv4"}

	// below the grow threshold: only the in-use gauges move
	e.dp.SetUsage(ip("172.18.0.200"), r1, 300)
	e.sync()
	m.want("srv6nat_node_ports_in_use", 300, v4...)
	m.want("srv6nat_node_port_utilization_ratio", 300.0/512, v4...)
	m.want("srv6nat_node_block_ports_in_use", 300, "egress", "web", "family", "IPv4", "block", fmtInt(s1))
	m.want("srv6nat_block_claims_total", 1, append(v4, "result", "claimed")...)

	// at the threshold: a second block (capacity doubles, ratio falls)
	e.dp.SetUsage(ip("172.18.0.200"), r1, 400)
	e.sync()
	m.want("srv6nat_block_claims_total", 2, append(v4, "result", "claimed")...)
	m.want("srv6nat_node_blocks", 2, append(v4, "state", "active")...)
	m.want("srv6nat_node_port_capacity", 1024, v4...)
	m.want("srv6nat_node_ports_in_use", 400, v4...)
	if got := len(m.series("srv6nat_node_block_capacity_ports", v4...)); got != 2 {
		t.Fatalf("per-block series: %d, want 2", got)
	}

	// load drops: the least used block (the new one) drains
	e.dp.SetUsage(ip("172.18.0.200"), r1, 20)
	e.sync()
	m.want("srv6nat_block_drains_total", 1, v4...)
	m.want("srv6nat_node_blocks", 1, append(v4, "state", "active")...)
	m.want("srv6nat_node_blocks", 1, append(v4, "state", "draining")...)
	m.want("srv6nat_node_port_capacity", 512, v4...)
	if got := len(m.series("srv6nat_node_block_capacity_ports", v4...)); got != 2 {
		t.Fatalf("a draining block keeps its per-block series: %d", got)
	}

	// load returns while a block drains: it is made active again, no new claim
	e.dp.SetUsage(ip("172.18.0.200"), r1, 400)
	e.sync()
	m.want("srv6nat_block_undrains_total", 1, v4...)
	m.want("srv6nat_block_claims_total", 2, append(v4, "result", "claimed")...)
	m.want("srv6nat_node_blocks", 2, append(v4, "state", "active")...)
	m.want("srv6nat_node_blocks", 0, append(v4, "state", "draining")...)

	// drain again, wait out the grace period: released
	e.dp.SetUsage(ip("172.18.0.200"), r1, 20)
	e.sync()
	m.want("srv6nat_block_drains_total", 2, v4...)
	e.clk = e.clk.Add(2 * time.Minute)
	e.sync()
	m.want("srv6nat_block_releases_total", 1, v4...)
	m.want("srv6nat_node_blocks", 0, append(v4, "state", "draining")...)
	if got := len(m.series("srv6nat_node_block_capacity_ports", v4...)); got != 1 {
		t.Fatalf("released block must lose its series: %d", got)
	}
}

func TestMetricsUsageErrorAndApplyError(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	m := metricsOf(t, e)
	e.sync()
	e.clk = e.clk.Add(10 * time.Second)
	e.sync()
	v4 := []string{"egress", "web", "family", "IPv4"}
	okAt := float64(e.clk.Unix())
	m.want("srv6nat_conntrack_usage_last_success_timestamp_seconds", okAt, v4...)

	e.dp.UsageErr = errors.New("conntrack: not found")
	e.clk = e.clk.Add(10 * time.Second)
	e.sync()
	m.want("srv6nat_conntrack_usage_errors_total", 1, v4...)
	m.want("srv6nat_conntrack_usage_last_success_timestamp_seconds", okAt, v4...) // stale: the alert fires on its age
	m.absent("srv6nat_node_ports_in_use", v4...)                                  // unknown is not zero
	m.absent("srv6nat_node_port_utilization_ratio", v4...)
	m.absent("srv6nat_node_block_ports_in_use", v4...)
	m.want("srv6nat_node_port_capacity", 512, v4...) // still known

	e.dp.UsageErr = nil
	e.dp.ApplyErr = errors.New("nft failed")
	e.clk = e.clk.Add(10 * time.Second)
	lastOK, _ := m.val("srv6nat_dataplane_apply_last_success_timestamp_seconds")
	e.dp.SetUsage(ip("172.18.0.200"), ar(uint16(firstCandidate("n1", 512)), uint16(firstCandidate("n1", 512)+511)), 5)
	e.clk = e.clk.Add(2 * time.Minute) // force the resync apply
	if _, err := e.r.Reconcile(context.Background(), reconcile.Request{}); err == nil {
		t.Fatal("want the apply error")
	}
	m.want("srv6nat_dataplane_apply_errors_total", 1)
	if v, _ := m.val("srv6nat_dataplane_apply_last_success_timestamp_seconds"); v != lastOK {
		t.Fatalf("a failed apply must not move the success timestamp: %v -> %v", lastOK, v)
	}
	// the state gauges were still published (they describe the API objects)
	m.want("srv6nat_node_ports_in_use", 5, v4...)
	if h := m.series("srv6nat_dataplane_apply_duration_seconds"); h[0].Histogram.GetSampleCount() < 2 {
		t.Fatal("a failed apply is observed too")
	}
}

func TestMetricsGatewayAndRemote(t *testing.T) {
	remote := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: "web-v4-2048"},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
			Start: 2048, End: 2559, NodeName: "n2", NodeSID: "fd5e:6e61:74::2", NodeAddress: "fc00::2"},
	}
	remote2 := &egressv1.PortBlock{
		ObjectMeta: metav1.ObjectMeta{Name: "web-v4-3072"},
		Spec: egressv1.PortBlockSpec{EgressNAT: "web", Family: egressv1.FamilyIPv4, EgressIP: "172.18.0.200",
			Start: 3072, End: 3583, NodeName: "n2", NodeSID: "fd5e:6e61:74::2", NodeAddress: "fc00::2"},
	}
	e := newEnv(t, append(baseObjs(), remote, remote2)...)
	m := metricsOf(t, e)
	e.el.leader["web"] = true
	e.sync()
	m.want("srv6nat_node_is_gateway", 1, "egress", "web")
	m.want("srv6nat_gateway_remote_blocks", 2, "egress", "web", "family", "IPv4")
	m.want("srv6nat_gateway_remote_nodes", 1, "egress", "web", "family", "IPv4")
	m.want("srv6nat_gateway_remote_blocks", 0, "egress", "web", "family", "IPv6")
	e.el.leader["web"] = false
	e.sync()
	m.want("srv6nat_node_is_gateway", 0, "egress", "web")
	m.want("srv6nat_gateway_remote_blocks", 0, "egress", "web", "family", "IPv4")
}

func TestMetricsEgressDeletedRemovesSeries(t *testing.T) {
	e := newEnv(t, append(baseObjs(), pod("p1", "n1", "10.244.1.5", web))...)
	m := metricsOf(t, e)
	e.el.leader["web"] = true
	guardPackets.WithLabelValues("web", "IPv4", "drop").Add(3)
	holdPackets.WithLabelValues("web", "IPv4", "timeout").Add(1)
	defer guardPackets.DeletePartialMatch(prometheus.Labels{"egress": "web"})
	defer holdPackets.DeletePartialMatch(prometheus.Labels{"egress": "web"})
	e.sync()
	e.sync()
	if n := m.egressSeries("web", guardPackets, holdPackets); n < 20 {
		t.Fatalf("expected many series for the egress, got %d", n)
	}
	if testutil.CollectAndCount(guardPackets) == 0 || testutil.CollectAndCount(holdPackets) == 0 {
		t.Fatal("setup")
	}

	var eg egressv1.EgressNAT
	if err := e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &eg); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Delete(context.Background(), &eg); err != nil {
		t.Fatal(err)
	}
	e.clk = e.clk.Add(10 * time.Second)
	e.sync()
	if n := m.egressSeries("web", guardPackets, holdPackets); n != 0 {
		fams, _ := m.reg.Gather()
		for _, f := range fams {
			for _, s := range f.Metric {
				if labelsMatch(s, map[string]string{"egress": "web"}) {
					t.Logf("left: %s %v", f.GetName(), s.Label)
				}
			}
		}
		t.Fatalf("%d series of the deleted egress left", n)
	}
	// the node-level series stay
	m.want("srv6nat_node_grow_threshold_ratio", 0.7)
	m.want("srv6nat_dataplane_apply_errors_total", 0)
}

func TestMetricsFamilyRemovedRemovesSeries(t *testing.T) {
	p := pod("p1", "n1", "10.244.1.5", web)
	p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: "fd00::5"})
	e := newEnv(t, append(baseObjs(), p)...)
	m := metricsOf(t, e)
	e.sync()
	m.want("srv6nat_node_blocks", 1, "egress", "web", "family", "IPv6", "state", "active")
	var eg egressv1.EgressNAT
	_ = e.c.Get(context.Background(), client.ObjectKey{Name: "web"}, &eg)
	eg.Spec.EgressIPs = []string{"172.18.0.200"}
	if err := e.c.Update(context.Background(), &eg); err != nil {
		t.Fatal(err)
	}
	e.sync()
	m.absent("srv6nat_node_blocks", "egress", "web", "family", "IPv6")
	m.absent("srv6nat_block_claims_total", "egress", "web", "family", "IPv6")
	m.want("srv6nat_node_blocks", 1, "egress", "web", "family", "IPv4", "state", "active")
}

func TestMetricsGatewayTransitions(t *testing.T) {
	ctx := context.Background()
	c := interceptorLeaseClient(fake.NewClientBuilder().WithScheme(scheme(t)).Build())
	nm := newNodeMetrics()
	reg := prometheus.NewPedanticRegistry()
	if err := nm.register(reg); err != nil {
		t.Fatal(err)
	}
	m := &mreg{t, reg}
	clk := t0
	a := &LeaseElector{Client: c.Client, Namespace: "ns", Identity: "a", RenewPeriod: time.Hour, Metrics: nm,
		RenewDeadline: 10 * time.Second, Now: func() time.Time { return clk }}
	defer a.Stop()
	a.Sync(ctx, []string{"web"})
	if !a.IsLeader("web") {
		t.Fatal("not leader")
	}
	m.want("srv6nat_gateway_transitions_total", 1, "egress", "web", "event", "acquired")

	// renewals fail with an API error: counted; once the deadline passed the
	// loss is noticed by the next step
	c.fail.Store(true)
	clk = clk.Add(4 * time.Second)
	a.step(ctx, "web")
	m.want("srv6nat_gateway_lease_renew_failures_total", 1, "egress", "web")
	m.want("srv6nat_gateway_transitions_total", 0, "egress", "web", "event", "lost")
	clk = clk.Add(8 * time.Second)
	a.step(ctx, "web")
	m.want("srv6nat_gateway_lease_renew_failures_total", 2, "egress", "web")
	m.want("srv6nat_gateway_transitions_total", 1, "egress", "web", "event", "lost")

	// the API is back: the lease is still ours, acquired again
	c.fail.Store(false)
	a.step(ctx, "web")
	m.want("srv6nat_gateway_transitions_total", 2, "egress", "web", "event", "acquired")

	// no longer a candidate: series removed
	a.Sync(ctx, nil)
	if n := m.egressSeries("web"); n != 0 {
		t.Fatalf("%d series left after the egress was dropped", n)
	}
}

// failingClient fails Get on Leases while fail is set.
type failingClient struct {
	client.Client
	fail atomic.Bool
}

func interceptorLeaseClient(c client.WithWatch) *failingClient {
	f := &failingClient{}
	f.Client = interceptor.NewClient(c, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if _, ok := obj.(*coordv1.Lease); ok && f.fail.Load() {
			return errors.New("apiserver unavailable")
		}
		return cl.Get(ctx, key, obj, opts...)
	}})
	return f
}
