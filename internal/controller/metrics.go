// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package controller

import (
	"sort"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// GC reasons of berth_controller_portblock_gc_total.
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
	mode           string          // announce mode
	steering       int             // len(status.steeringNodes)
	lbAssigned     map[string]bool // family -> assigned (announce mode Service only)
}

// NewMetrics returns the controller metrics (not registered yet).
func NewMetrics() *Metrics {
	m := &Metrics{gc: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "berth_controller_portblock_gc_total",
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
	dBlocksAllocated = prometheus.NewDesc("berth_egress_blocks_allocated", "PortBlocks that exist for the egress and family (all nodes, active and draining).", []string{"egress", "family"}, nil)
	dBlocksTotal     = prometheus.NewDesc("berth_egress_blocks_total", "Capacity of the egress' port range in blocks (portRange / blockSize).", []string{"egress", "family"}, nil)
	dAllocRatio      = prometheus.NewDesc("berth_egress_allocation_ratio", "berth_egress_blocks_allocated / berth_egress_blocks_total.", []string{"egress", "family"}, nil)
	dNodes           = prometheus.NewDesc("berth_egress_nodes_with_blocks", "Distinct nodes that hold at least one block of the egress and family.", []string{"egress", "family"}, nil)
	dValid           = prometheus.NewDesc("berth_egress_valid", "1 when the EgressNAT spec is valid (condition Valid), 0 when it is rejected.", []string{"egress"}, nil)
	dGateway         = prometheus.NewDesc("berth_egress_gateway_elected", "1 when status.gatewayNode names an existing node (condition GatewayElected).", []string{"egress"}, nil)
	dAnnounceMode    = prometheus.NewDesc("berth_egress_announce_mode", "1 for the announce mode of the egress (mode Builtin or Service).", []string{"egress", "mode"}, nil)
	dSteeringNodes   = prometheus.NewDesc("berth_egress_steering_nodes", "Nodes that receive and steer return traffic (status.steeringNodes): the gateway (Builtin), or the ready endpoints of the Service while an egress IP is assigned (Service).", []string{"egress"}, nil)
	dLBAssigned      = prometheus.NewDesc("berth_egress_lb_ip_assigned", "Announce mode Service: 1 when the load-balancer implementation assigned the egress IP of the family to the Service (condition LoadBalancerAssigned).", []string{"egress", "family"}, nil)
	dOverlap         = prometheus.NewDesc("berth_egress_destination_overlap", "1 when another EgressNAT lists an identical destination prefix (condition DestinationOverlap).", []string{"egress"}, nil)
)

// Describe implements prometheus.Collector.
func (m *Metrics) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{dBlocksAllocated, dBlocksTotal, dAllocRatio, dNodes, dValid, dGateway, dOverlap, dAnnounceMode, dSteeringNodes, dLBAssigned} {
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
		if e.mode != "" {
			g(dAnnounceMode, 1, e.name, e.mode)
		}
		g(dSteeringNodes, float64(e.steering), e.name)
		fams := make([]string, 0, len(e.lbAssigned))
		for f := range e.lbAssigned {
			fams = append(fams, f)
		}
		sort.Strings(fams)
		for _, f := range fams {
			g(dLBAssigned, b2f(e.lbAssigned[f]), e.name, f)
		}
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
