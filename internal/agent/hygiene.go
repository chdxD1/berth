// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/dataplane"
)

// gcRegistry forgets registrations whose pod is gone (at most once a minute):
// tombstones of pods the cache no longer has, and active registrations the
// informer never showed after registryGrace whose pod the API server does
// not have (any more) under that UID.
func (r *Reconciler) gcRegistry(ctx context.Context, pods []corev1.Pod, regs []cni.Registration, now time.Time) {
	if r.Registry == nil || now.Sub(r.lastGC) < time.Minute {
		return
	}
	r.lastGC = now
	live := map[string]bool{}
	for i := range pods {
		live[string(pods[i].UID)] = true
	}
	gone := map[string]bool{}
	for _, reg := range regs {
		if live[reg.UID] {
			continue
		}
		switch {
		case !reg.Active():
			if now.Sub(*reg.Deleted) > time.Minute {
				gone[reg.ContainerID] = true
			}
		case now.Sub(reg.Added) > registryGrace:
			if r.APIReader == nil {
				gone[reg.ContainerID] = true
				continue
			}
			var p corev1.Pod
			err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: reg.Namespace, Name: reg.Name}, &p)
			if apierrors.IsNotFound(err) || (err == nil && string(p.UID) != reg.UID) {
				gone[reg.ContainerID] = true
			}
		}
	}
	if len(gone) > 0 {
		n := r.Registry.Forget(func(reg cni.Registration) bool { return gone[reg.ContainerID] })
		log.FromContext(ctx).Info("forgot CNI registrations of pods that are gone", "count", n)
	}
}

func stateIPs(s dataplane.State) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, e := range s.Egresses {
		for _, f := range e.Families {
			for _, ip := range f.LocalPodIPs {
				m[ip] = true
			}
		}
	}
	return m
}

func stateEIPs(ss ...dataplane.State) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range ss {
		for _, e := range s.Egresses {
			for _, f := range e.Families {
				m[f.EgressIP] = true
			}
		}
	}
	return m
}

// conntrackHygiene runs after an Apply:
//   - new addresses of young pods: flows that already left un-NATed (the pod
//     sent before its rules existed: no CNI chain, or the pod was selected via
//     the watch path) are deleted, so their next packet is NATed or guarded;
//   - addresses of pods that are gone (CNI DEL, pod deleted): their flows NATed
//     to our egress IPs are deleted (a later pod with the same address must
//     not inherit them).
func (r *Reconciler) conntrackHygiene(ctx context.Context, prev dataplane.State, prevValid bool, cur dataplane.State, local []localPod, now time.Time) {
	cc, ok := r.DP.(dataplane.ConntrackCleaner)
	if !ok {
		return
	}
	logger := log.FromContext(ctx)
	owner := map[netip.Addr]localPod{}
	for _, lp := range local {
		for _, ip := range lp.ips {
			owner[ip] = lp
		}
	}
	before := map[netip.Addr]bool{}
	if prevValid {
		before = stateIPs(prev)
	}
	now4 := stateIPs(cur)
	ours := stateEIPs(prev, cur)
	for ip := range now4 {
		lp, known := owner[ip]
		if before[ip] || !known || now.Sub(lp.created) > youngPod {
			continue
		}
		shouldNAT := func(dst netip.Addr) bool {
			res := dataplane.Resolve(cur, ip, dst)
			return res.Egress != "" && (res.Policy == dataplane.UnavailableDrop || res.Policy == dataplane.UnavailableHold)
		}
		n, err := cc.FlushLeaked(ctx, ip, shouldNAT, func(a netip.Addr) bool { return ours[a] })
		if err != nil {
			logger.Info("conntrack check of a new pod address failed", "ip", ip.String(), "error", err.Error())
		}
		if n > 0 {
			conntrackFlushed.WithLabelValues("leaked").Add(float64(n))
			logger.Info("deleted flows that had left un-NATed before the pod's rules existed", "pod", lp.pod.Namespace+"/"+lp.pod.Name, "ip", ip.String(), "flows", n)
		}
	}
	for ip := range before {
		if now4[ip] {
			continue
		}
		if _, alive := owner[ip]; alive {
			continue // still running, merely not selected any more: handled by the stale sweep below
		}
		var eips []netip.Addr
		for a := range stateEIPs(prev) {
			if a.Is4() == ip.Is4() {
				eips = append(eips, a)
			}
		}
		n, err := cc.FlushEgress(ctx, ip, eips)
		if err != nil {
			logger.Info("conntrack flush of a removed pod address failed", "ip", ip.String(), "error", err.Error())
		}
		if n > 0 {
			conntrackFlushed.WithLabelValues("deleted").Add(float64(n))
		}
	}
	// destinations, exclusions, bypass ranges or the selection changed (or the
	// agent just started and does not know what changed meanwhile): flows NATed
	// to an egress IP that the current rules would not NAT to it any more are
	// deleted, so removing a destination ends the traffic through the egress
	// instead of letting established flows use it indefinitely.
	if prevValid && dataplane.Equal(resolutionInputs(prev), resolutionInputs(cur)) {
		return
	}
	known := now4
	for ip := range before {
		known[ip] = true
	}
	for eip := range ours {
		n, err := cc.FlushStale(ctx, eip, func(src, dst netip.Addr) bool {
			if !known[src] {
				return false
			}
			res := dataplane.Resolve(cur, src, dst)
			return res.Egress == "" || res.EgressIP != eip
		})
		if err != nil {
			logger.Info("conntrack sweep of flows that are not NATed any more failed", "egressIP", eip.String(), "error", err.Error())
		}
		if n > 0 {
			conntrackFlushed.WithLabelValues("stale").Add(float64(n))
			logger.Info("deleted flows whose destination or pod is not NATed by the egress any more", "egressIP", eip.String(), "flows", n)
		}
	}
}

// resolutionInputs keeps the parts of s the destination resolution depends on.
func resolutionInputs(s dataplane.State) dataplane.State {
	out := dataplane.State{}
	for _, e := range s.Egresses {
		ne := dataplane.EgressState{Name: e.Name}
		for _, f := range e.Families {
			ne.Families = append(ne.Families, dataplane.FamilyState{Family: f.Family, EgressIP: f.EgressIP, LocalPodIPs: f.LocalPodIPs,
				ExcludedCIDRs: f.ExcludedCIDRs, Destinations: f.Destinations, BypassCIDRs: f.BypassCIDRs})
		}
		out.Egresses = append(out.Egresses, ne)
	}
	return out
}

// observeCounters turns the guard's nft counters into metrics, a log line and
// (at most once a minute per egress/family) an event on the EgressNAT.
func (r *Reconciler) observeCounters(ctx context.Context, st dataplane.State, byName map[string]*egressv1.EgressNAT, now time.Time) {
	cr, ok := r.DP.(dataplane.CounterReader)
	if !ok {
		return
	}
	cur, err := cr.Counters(ctx)
	if err != nil {
		log.FromContext(ctx).V(1).Info("reading nft counters failed", "error", err.Error())
		return
	}
	r.mu.Lock()
	if r.counters == nil {
		r.counters = map[string]uint64{}
		for k, v := range cur { // first read: baseline, not a delta
			r.counters[k] = v
		}
	}
	prev := r.counters
	r.counters = cur
	r.mu.Unlock()
	for _, e := range st.Egresses {
		for _, f := range e.Families {
			fam := fmt.Sprintf("IPv%d", f.Family)
			if f.ServiceMode {
				for kind, result := range map[string]string{dataplane.CounterRx: "received", dataplane.CounterLocal: "local", dataplane.CounterUnsteered: "dropped"} {
					name := dataplane.CounterName(kind, f.Family, e.Name)
					v, ok := cur[name]
					if !ok {
						continue
					}
					c := steeringPackets.WithLabelValues(e.Name, fam, result)
					// new or re-created counter: everything it counted is new
					if p, had := prev[name]; had && v >= p {
						c.Add(float64(v - p))
					} else {
						c.Add(float64(v))
					}
				}
			}
			for _, kind := range []string{dataplane.CounterDrop, dataplane.CounterHold} {
				name := dataplane.CounterName(kind, f.Family, e.Name)
				v, ok := cur[name]
				if !ok {
					continue
				}
				p, had := prev[name]
				delta := v
				if had && v >= p {
					delta = v - p
				}
				if delta == 0 {
					continue
				}
				guardPackets.WithLabelValues(e.Name, fam, kind).Add(float64(delta))
				reason := "no active port block on this node"
				if len(f.ActiveBlocks) > 0 {
					reason = "cannot be SNATed (conntrack state invalid/untracked, or a protocol other than tcp/udp/sctp/icmp)"
				}
				log.FromContext(ctx).Info("leak guard", "action", kind, "egressnat", e.Name, "family", fam, "packets", delta, "total", v, "reason", reason)
				if kind != dataplane.CounterDrop || !r.rateOK("LeakGuardDrop/"+e.Name+"/"+fam, now, time.Minute) {
					continue
				}
				if obj := byName[e.Name]; obj != nil {
					r.event(obj, corev1.EventTypeWarning, "LeakGuardDrop", "node %s dropped %d %s packets of selected pods (%d in total): %s (onUnavailable %s)",
						st.NodeName, delta, fam, v, reason, obj.Spec.EffectiveOnUnavailable())
				}
			}
		}
	}
}
