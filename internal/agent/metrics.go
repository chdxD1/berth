// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Metrics of the leak protection (served on --metrics-bind-address).
var (
	guardPackets = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_guard_packets_total",
		Help: "Packets of selected pods the leak guard dropped or queued, per egress and family (action drop|hold), from the nft counters.",
	}, []string{"egress", "family", "action"})
	holdPackets = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_hold_packets_total",
		Help: "Held packets by outcome: released (accepted after the egress got a block), passed (not ours any more), dropped (policy changed to Drop), timeout, overflow.",
	}, []string{"egress", "family", "result"})
	holdLatency = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "berth_hold_release_seconds",
		Help:    "Time a held packet waited until it was released.",
		Buckets: []float64{.01, .025, .05, .1, .25, .5, 1, 2, 5},
	})
	cniRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_cni_requests_total",
		Help: "CNI plugin requests handled by the agent, by command and result (ok, error, timeout: the dataplane did not cover the pod in time).",
	}, []string{"command", "result"})
	cniAddWait = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "berth_cni_add_seconds",
		Help:    "Time a CNI ADD of a selected pod waited for the dataplane.",
		Buckets: []float64{.05, .1, .25, .5, 1, 2, 5, 10},
	})
	steeringPackets = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_steering_packets_total",
		Help: "Announce mode Service: packets to the egress IP this node received (received), handed to local conntrack because the port is in one of its own blocks (local), or dropped because no block matches (dropped), from the nft counters. Steered to another node = received - local - dropped.",
	}, []string{"egress", "family", "result"})
	conntrackFlushed = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_conntrack_flushes_total",
		Help: "conntrack deletions for pod addresses: leaked (flows that left un-NATed before the pod's rules existed), deleted (flows of a deleted pod NATed to an egress IP), stale (flows NATed to an egress IP whose destination or pod the egress does not cover any more).",
	}, []string{"reason"})
	chainReasserts = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "berth_cni_chain_reasserts_total",
		Help: "Times the berth entry had to be written into the active CNI conflist again after another component rewrote it (auto mode).",
	})
	chainGap = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "berth_cni_chain_gap_seconds",
		Help:    "Time between a rewrite of the active CNI conflist without the berth entry and the re-assert (pods created in this window are not gated).",
		Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 5, 10},
	})
)

func init() {
	metrics.Registry.MustRegister(guardPackets, holdPackets, steeringPackets, holdLatency, cniRequests, cniAddWait, conntrackFlushed, chainReasserts, chainGap)
	// exported from 0, so that increase() sees the first request, and so that
	// the series exist on an agent that has not seen a CNI request yet
	for _, c := range []string{"ADD", "DEL", "CHECK", "GC"} {
		for _, r := range []string{"ok", "error", "timeout"} {
			cniRequests.WithLabelValues(c, r)
		}
	}
	for _, r := range []string{"leaked", "deleted", "stale"} {
		conntrackFlushed.WithLabelValues(r)
	}
}

// Block states of the berth_node_blocks metric.
const (
	stateActive   = "active"
	stateDraining = "draining"
)

// Results of berth_block_claims_total.
const (
	claimResultClaimed   = "claimed"
	claimResultCollision = "collision"
	claimResultExhausted = "exhausted"
	claimResultError     = "error"
)

// Events of berth_gateway_transitions_total.
const (
	gwAcquired = "acquired"
	gwLost     = "lost"
)

// nodeMetrics are the per-node block and gateway metrics. The state gauges are
// exported by a collector that serves an immutable snapshot rebuilt on every
// sync, so that the series of an egress, family or block that is gone vanish
// at once and a scrape never sees a half-updated set. The counters are plain
// vectors whose series are deleted when their egress (or family) disappears.
// One instance is shared by the Reconciler and the LeaseElector.
type nodeMetrics struct {
	claims        *prometheus.CounterVec
	releases      *prometheus.CounterVec
	drains        *prometheus.CounterVec
	undrains      *prometheus.CounterVec
	usageErrors   *prometheus.CounterVec
	gwTransitions *prometheus.CounterVec
	leaseFailures *prometheus.CounterVec
	applyDuration prometheus.Histogram
	applyErrors   prometheus.Counter
	applyLastOK   prometheus.Gauge

	mu   sync.Mutex
	snap nodeSnap
}

func newNodeMetrics() *nodeMetrics {
	fam := []string{"egress", "family"}
	cv := func(name, help string, labels []string) *prometheus.CounterVec {
		return prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
	}
	return &nodeMetrics{
		claims:        cv("berth_block_claims_total", "Port block claim attempts of this node by result: claimed, collision (a candidate block was taken by another node: the next candidate is tried), exhausted (no free block left in the range), error (API error).", []string{"egress", "family", "result"}),
		releases:      cv("berth_block_releases_total", "Port blocks this node released (deleted) after they drained.", fam),
		drains:        cv("berth_block_drains_total", "Times this node started draining one of its active blocks.", fam),
		undrains:      cv("berth_block_undrains_total", "Times this node made a draining block active again instead of claiming a new one.", fam),
		usageErrors:   cv("berth_conntrack_usage_errors_total", "Failed conntrack usage samples of the owned blocks (while failing, nothing is drained or released and at most the first block is claimed).", fam),
		gwTransitions: cv("berth_gateway_transitions_total", "Times this node acquired or lost the gateway role of an egress.", []string{"egress", "event"}),
		leaseFailures: cv("berth_gateway_lease_renew_failures_total", "Gateway lease acquire/renew attempts that failed with an API error (not: lost a race).", []string{"egress"}),
		applyDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "berth_dataplane_apply_duration_seconds", Help: "Duration of a dataplane apply (nftables, routes, rules, devices), successful or not.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}),
		applyErrors: prometheus.NewCounter(prometheus.CounterOpts{Name: "berth_dataplane_apply_errors_total", Help: "Failed dataplane applies."}),
		applyLastOK: prometheus.NewGauge(prometheus.GaugeOpts{Name: "berth_dataplane_apply_last_success_timestamp_seconds", Help: "Unix time of the last successful dataplane apply (at least every --resync-period)."}),
	}
}

// register adds every collector of m to reg.
func (m *nodeMetrics) register(reg prometheus.Registerer) error {
	for _, c := range []prometheus.Collector{m.claims, m.releases, m.drains, m.undrains, m.usageErrors, m.gwTransitions,
		m.leaseFailures, m.applyDuration, m.applyErrors, m.applyLastOK, m} {
		if err := reg.Register(c); err != nil {
			return err
		}
	}
	return nil
}

// nodeSnap is what the state gauges report.
type nodeSnap struct {
	grow, shrink float64
	gateway      map[string]bool // egress -> this node is its gateway
	fams         []famSnap
}

type blockSnap struct {
	start    int
	capacity int
	inUse    int // meaningful when famSnap.usageKnown
}

type famSnap struct {
	egress, family   string
	active, draining int
	pods             int
	capacity, inUse  int  // active blocks only
	usageKnown       bool // false: in-use values and the ratio are not exported
	blocks           []blockSnap
	usageOK          time.Time // last successful usage sample (zero: none)
	remoteBlocks     int
	remoteNodes      int
}

func (m *nodeMetrics) publish(s nodeSnap) {
	m.mu.Lock()
	m.snap = s
	m.mu.Unlock()
}

// touch creates the counter series of an egress/family with value 0, so that
// rate()/increase() see the first event.
func (m *nodeMetrics) touch(egress, family string) {
	for _, r := range []string{claimResultClaimed, claimResultCollision, claimResultExhausted, claimResultError} {
		m.claims.WithLabelValues(egress, family, r)
	}
	m.releases.WithLabelValues(egress, family)
	m.drains.WithLabelValues(egress, family)
	m.undrains.WithLabelValues(egress, family)
	m.usageErrors.WithLabelValues(egress, family)
}

// forgetFamily deletes every counter series of one egress/family.
func (m *nodeMetrics) forgetFamily(egress, family string) {
	l := prometheus.Labels{"egress": egress, "family": family}
	for _, v := range []*prometheus.CounterVec{m.claims, m.releases, m.drains, m.undrains, m.usageErrors, guardPackets, holdPackets, steeringPackets} {
		v.DeletePartialMatch(l)
	}
}

// forgetEgress deletes every counter series of an egress.
func (m *nodeMetrics) forgetEgress(egress string) {
	l := prometheus.Labels{"egress": egress}
	for _, v := range []*prometheus.CounterVec{m.claims, m.releases, m.drains, m.undrains, m.usageErrors, m.gwTransitions, m.leaseFailures, guardPackets, holdPackets, steeringPackets} {
		v.DeletePartialMatch(l)
	}
}

var (
	fq = func(n string) string { return "berth_" + n }
	dn = func(n, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc(fq(n), help, labels, nil)
	}
	descBlocks      = dn("node_blocks", "Port blocks owned by this node, by state (active: used for new connections, draining: only replies are accepted).", "egress", "family", "state")
	descBlockInUse  = dn("node_block_ports_in_use", "Live NAT mappings (conntrack entries) inside one owned block; block is the first port of the block. Absent while the usage sample fails.", "egress", "family", "block")
	descBlockCap    = dn("node_block_capacity_ports", "Ports of one owned block (active and draining blocks); block is the first port of the block.", "egress", "family", "block")
	descInUse       = dn("node_ports_in_use", "Live NAT mappings inside the active blocks of this node. Absent while the usage sample fails.", "egress", "family")
	descCapacity    = dn("node_port_capacity", "Ports of the active blocks of this node (block size x active blocks).", "egress", "family")
	descUtilization = dn("node_port_utilization_ratio", "node_ports_in_use / node_port_capacity of the active blocks (the quantity compared with the grow/shrink thresholds). Absent without active blocks or while the usage sample fails.", "egress", "family")
	descPods        = dn("node_selected_pods", "Pods on this node the egress selects and that need a block of this family (an address of the family, or no address yet).", "egress", "family")
	descUsageTS     = dn("conntrack_usage_last_success_timestamp_seconds", "Unix time of the last successful conntrack usage sample of the owned blocks. Absent while the node owns no block of the egress/family.", "egress", "family")
	descGrow        = dn("node_grow_threshold_ratio", "Configured --grow-threshold: another block is obtained when utilization reaches it.")
	descShrink      = dn("node_shrink_threshold_ratio", "Configured --shrink-threshold: a block is drained when the others would stay below it.")
	descIsGateway   = dn("node_is_gateway", "1 when this node currently steers return traffic of the egress: it holds the gateway lease (announce mode Builtin), or it is eligible and an egress IP is assigned to the Service (announce mode Service).", "egress")
	descRemoteBlk   = dn("gateway_remote_blocks", "Blocks of other nodes this node steers return traffic for (0 unless it is the gateway).", "egress", "family")
	descRemoteNodes = dn("gateway_remote_nodes", "Distinct other nodes this node steers return traffic to (0 unless it is the gateway).", "egress", "family")
)

// Describe implements prometheus.Collector.
func (m *nodeMetrics) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descBlocks, descBlockInUse, descBlockCap, descInUse, descCapacity, descUtilization, descPods,
		descUsageTS, descGrow, descShrink, descIsGateway, descRemoteBlk, descRemoteNodes} {
		ch <- d
	}
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

// Collect implements prometheus.Collector.
func (m *nodeMetrics) Collect(ch chan<- prometheus.Metric) {
	m.mu.Lock()
	s := m.snap
	m.mu.Unlock()
	if s.gateway == nil && len(s.fams) == 0 && s.grow == 0 {
		return // nothing synced yet
	}
	g := func(d *prometheus.Desc, v float64, lv ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, lv...)
	}
	g(descGrow, s.grow)
	g(descShrink, s.shrink)
	names := make([]string, 0, len(s.gateway))
	for n := range s.gateway {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		v := 0.0
		if s.gateway[n] {
			v = 1
		}
		g(descIsGateway, v, n)
	}
	for _, f := range s.fams {
		g(descBlocks, float64(f.active), f.egress, f.family, stateActive)
		g(descBlocks, float64(f.draining), f.egress, f.family, stateDraining)
		g(descPods, float64(f.pods), f.egress, f.family)
		g(descCapacity, float64(f.capacity), f.egress, f.family)
		g(descRemoteBlk, float64(f.remoteBlocks), f.egress, f.family)
		g(descRemoteNodes, float64(f.remoteNodes), f.egress, f.family)
		if f.usageKnown {
			g(descInUse, float64(f.inUse), f.egress, f.family)
			if f.capacity > 0 {
				g(descUtilization, float64(f.inUse)/float64(f.capacity), f.egress, f.family)
			}
		}
		if !f.usageOK.IsZero() {
			g(descUsageTS, unixSeconds(f.usageOK), f.egress, f.family)
		}
		for _, b := range f.blocks {
			start := strconv.Itoa(b.start)
			g(descBlockCap, float64(b.capacity), f.egress, f.family, start)
			if f.usageKnown {
				g(descBlockInUse, float64(b.inUse), f.egress, f.family, start)
			}
		}
	}
}

// ObserveChainReassert records a re-assert of the CNI chain entry.
func ObserveChainReassert(gapSeconds float64) {
	chainReasserts.Inc()
	chainGap.Observe(gapSeconds)
}
