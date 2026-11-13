package controller

import (
	"sort"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// GC reasons of srv6nat_controller_portblock_gc_total.
const (
	ReasonEgressDeleted = "egress_deleted"
	ReasonNodeDeleted   = "node_deleted"
	ReasonEgressIP      = "egress_ip_mismatch"
	ReasonInvalidBlock  = "invalid_block"
	ReasonOverlap       = "overlap"
)

var gcReasons = []string{ReasonEgressDeleted, ReasonNodeDeleted, ReasonEgressIP, ReasonInvalidBlock, ReasonOverlap}

// Metrics are the cluster-wide allocation metrics of the controller. The
// state gauges are served from a snapshot rebuilt on every reconcile, so the
// series of a deleted EgressNAT disappear with the next one. Only the elected
// controller replica reconciles and therefore exports them.
type Metrics struct {
	gc *prometheus.CounterVec

	mu   sync.Mutex
	snap []egressSnap
	done bool
}

type famCount struct {
	family           string
	allocated, total int
	nodes            int
}

type egressSnap struct {
	name           string
	valid, gateway bool
	overlap        bool
	fams           []famCount
}

// NewMetrics returns the controller metrics (not registered yet).
func NewMetrics() *Metrics {
	m := &Metrics{gc: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "srv6nat_controller_portblock_gc_total",
		Help: "PortBlocks the controller deleted as a safety net, by reason: egress_deleted, node_deleted, egress_ip_mismatch, invalid_block (not a valid block of the current spec), overlap.",
	}, []string{"reason"})}
	for _, r := range gcReasons {
		m.gc.WithLabelValues(r)
	}
	return m
}

// Register adds the collectors to reg.
func (m *Metrics) Register(reg prometheus.Registerer) error {
	if err := reg.Register(m.gc); err != nil {
		return err
	}
	return reg.Register(m)
}

func (m *Metrics) publish(s []egressSnap) {
	m.mu.Lock()
	m.snap, m.done = s, true
	m.mu.Unlock()
}

var (
	dBlocksAllocated = prometheus.NewDesc("srv6nat_egress_blocks_allocated", "PortBlocks that exist for the egress and family (all nodes, active and draining).", []string{"egress", "family"}, nil)
	dBlocksTotal     = prometheus.NewDesc("srv6nat_egress_blocks_total", "Capacity of the egress' port range in blocks (portRange / blockSize).", []string{"egress", "family"}, nil)
	dAllocRatio      = prometheus.NewDesc("srv6nat_egress_allocation_ratio", "srv6nat_egress_blocks_allocated / srv6nat_egress_blocks_total.", []string{"egress", "family"}, nil)
	dNodes           = prometheus.NewDesc("srv6nat_egress_nodes_with_blocks", "Distinct nodes that hold at least one block of the egress and family.", []string{"egress", "family"}, nil)
	dValid           = prometheus.NewDesc("srv6nat_egress_valid", "1 when the EgressNAT spec is valid (condition Valid), 0 when it is rejected.", []string{"egress"}, nil)
	dGateway         = prometheus.NewDesc("srv6nat_egress_gateway_elected", "1 when status.gatewayNode names an existing node (condition GatewayElected).", []string{"egress"}, nil)
	dOverlap         = prometheus.NewDesc("srv6nat_egress_destination_overlap", "1 when another EgressNAT lists an identical destination prefix (condition DestinationOverlap).", []string{"egress"}, nil)
)

// Describe implements prometheus.Collector.
func (m *Metrics) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{dBlocksAllocated, dBlocksTotal, dAllocRatio, dNodes, dValid, dGateway, dOverlap} {
		ch <- d
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// Collect implements prometheus.Collector.
func (m *Metrics) Collect(ch chan<- prometheus.Metric) {
	m.mu.Lock()
	snap, done := m.snap, m.done
	m.mu.Unlock()
	if !done {
		return
	}
	g := func(d *prometheus.Desc, v float64, lv ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, lv...)
	}
	for _, e := range snap {
		g(dValid, b2f(e.valid), e.name)
		g(dGateway, b2f(e.gateway), e.name)
		g(dOverlap, b2f(e.overlap), e.name)
		for _, f := range e.fams {
			g(dBlocksAllocated, float64(f.allocated), e.name, f.family)
			g(dBlocksTotal, float64(f.total), e.name, f.family)
			if f.total > 0 {
				g(dAllocRatio, float64(f.allocated)/float64(f.total), e.name, f.family)
			}
			g(dNodes, float64(f.nodes), e.name, f.family)
		}
	}
}

func sortSnap(s []egressSnap) {
	sort.Slice(s, func(i, j int) bool { return s[i].name < s[j].name })
}
