// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// LeasePrefix is prepended to the EgressNAT name to form the Lease name.
const LeasePrefix = "berth-gw-"

// Elector decides which node is the gateway of each EgressNAT.
type Elector interface {
	// Sync sets the EgressNATs this node wants to be gateway candidate for.
	// Leases of EgressNATs no longer wanted are released.
	Sync(ctx context.Context, wanted []string)
	// IsLeader reports whether this node currently holds the gateway role.
	IsLeader(egress string) bool
}

// TryAcquireOrRenew performs one step of a Lease based election. It returns
// true when identity holds the lease after the call. Conflicts and lost races
// are reported as (false, nil).
func TryAcquireOrRenew(ctx context.Context, c client.Client, ns, name, identity string, duration time.Duration, now time.Time) (bool, error) {
	secs := int32(duration / time.Second)
	mt := metav1.NewMicroTime(now)
	var l coordv1.Lease
	err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &l)
	if apierrors.IsNotFound(err) {
		zero := int32(0)
		l = coordv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Spec: coordv1.LeaseSpec{
				HolderIdentity: &identity, LeaseDurationSeconds: &secs,
				AcquireTime: &mt, RenewTime: &mt, LeaseTransitions: &zero,
			},
		}
		if err := c.Create(ctx, &l); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	holder := ""
	if l.Spec.HolderIdentity != nil {
		holder = *l.Spec.HolderIdentity
	}
	switch {
	case holder == identity:
		l.Spec.RenewTime = &mt
		l.Spec.LeaseDurationSeconds = &secs
	case holder == "" || leaseExpired(&l, now):
		trans := int32(0)
		if l.Spec.LeaseTransitions != nil {
			trans = *l.Spec.LeaseTransitions
		}
		trans++
		l.Spec.HolderIdentity = &identity
		l.Spec.AcquireTime = &mt
		l.Spec.RenewTime = &mt
		l.Spec.LeaseDurationSeconds = &secs
		l.Spec.LeaseTransitions = &trans
	default:
		return false, nil
	}
	if err := c.Update(ctx, &l); err != nil {
		if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func leaseExpired(l *coordv1.Lease, now time.Time) bool {
	if l.Spec.RenewTime == nil {
		return true
	}
	d := 15 * time.Second
	if l.Spec.LeaseDurationSeconds != nil {
		d = time.Duration(*l.Spec.LeaseDurationSeconds) * time.Second
	}
	return now.After(l.Spec.RenewTime.Add(d))
}

// ReleaseLease clears the holder if identity holds the lease.
func ReleaseLease(ctx context.Context, c client.Client, ns, name, identity string) error {
	var l coordv1.Lease
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &l); err != nil {
		return client.IgnoreNotFound(err)
	}
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != identity {
		return nil
	}
	empty := ""
	l.Spec.HolderIdentity = &empty
	l.Spec.RenewTime = nil
	if err := c.Update(ctx, &l); err != nil && !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) {
		return err
	}
	return nil
}

// LeaseElector runs one small acquire/renew loop per wanted EgressNAT.
// Leadership is dropped locally when no renewal succeeded within RenewDeadline.
type LeaseElector struct {
	Client        client.Client
	Namespace     string
	Identity      string
	LeaseDuration time.Duration // default 15s
	RenewPeriod   time.Duration // default 5s
	RenewDeadline time.Duration // default 10s
	Log           logr.Logger
	// OnChange is called (from loop goroutines) when leadership of an egress flips.
	OnChange func()
	Now      func() time.Time
	// Metrics receives transition and lease failure counts (nil: none).
	Metrics *nodeMetrics

	mu     sync.Mutex
	loops  map[string]loop
	lastOK map[string]time.Time // last successful acquire/renew
	led    map[string]bool      // leadership as last reported to the metrics
}

func (e *LeaseElector) defaults() {
	if e.LeaseDuration == 0 {
		e.LeaseDuration = 15 * time.Second
	}
	if e.RenewPeriod == 0 {
		e.RenewPeriod = 5 * time.Second
	}
	if e.RenewDeadline == 0 {
		e.RenewDeadline = 10 * time.Second
	}
	if e.Now == nil {
		e.Now = time.Now
	}
}

type loop struct {
	cancel context.CancelFunc
	done   chan struct{} // closed when the loop goroutine returned
}

// Sync starts loops for newly wanted egresses and stops (and releases) others.
func (e *LeaseElector) Sync(ctx context.Context, wanted []string) {
	e.mu.Lock()
	e.defaults()
	if e.loops == nil {
		e.loops = map[string]loop{}
		e.lastOK = map[string]time.Time{}
	}
	if e.led == nil {
		e.led = map[string]bool{}
	}
	want := map[string]bool{}
	for _, w := range wanted {
		want[w] = true
	}
	var stopped []string
	var waits []chan struct{}
	for name, lp := range e.loops {
		if !want[name] {
			lp.cancel()
			waits = append(waits, lp.done)
			delete(e.loops, name)
			if _, ok := e.lastOK[name]; ok {
				stopped = append(stopped, name)
			}
			delete(e.lastOK, name)
			delete(e.led, name)
			if e.Metrics != nil { // no stale series for an egress this node no longer serves
				e.Metrics.gwTransitions.DeletePartialMatch(prometheus.Labels{"egress": name})
				e.Metrics.leaseFailures.DeletePartialMatch(prometheus.Labels{"egress": name})
			}
		}
	}
	started := map[string]context.Context{}
	for name := range want {
		if _, ok := e.loops[name]; ok {
			continue
		}
		// The loop must outlive the reconcile call, so derive from Background but
		// keep values (logger) from ctx.
		lctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		e.loops[name] = loop{cancel: cancel, done: make(chan struct{})}
		started[name] = lctx
	}
	done := map[string]chan struct{}{}
	for name := range started {
		done[name] = e.loops[name].done
	}
	e.mu.Unlock()
	// A renewal still in flight could otherwise land after the release below
	// (the release ignores conflicts) and keep the lease for a full duration.
	for _, w := range waits {
		<-w
	}
	// The first acquire/renew runs synchronously, so that IsLeader is already
	// accurate for the reconcile that called Sync. Otherwise a restarted agent
	// that still holds the lease would render one dataplane without the
	// gateway role (proxy ARP/NDP, steering, tunnel removed) and clear
	// status.gatewayNode before its loop renewed the lease: a traffic blip on
	// every gateway agent restart.
	for name, lctx := range started {
		if e.Metrics != nil { // series from 0, so increase() sees the first event
			e.Metrics.leaseFailures.WithLabelValues(name)
			e.Metrics.gwTransitions.WithLabelValues(name, gwAcquired)
			e.Metrics.gwTransitions.WithLabelValues(name, gwLost)
		}
		e.step(lctx, name)
		go e.run(lctx, name, done[name])
	}
	for _, name := range stopped {
		if err := ReleaseLease(ctx, e.Client, e.Namespace, LeasePrefix+name, e.Identity); err != nil {
			e.Log.Error(err, "releasing gateway lease", "egressnat", name)
		}
	}
	if len(stopped) > 0 && e.OnChange != nil {
		e.OnChange()
	}
}

// IsLeader reports leadership based on the last successful renewal.
func (e *LeaseElector) IsLeader(egress string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.defaults()
	t, ok := e.lastOK[egress]
	return ok && e.Now().Sub(t) < e.RenewDeadline
}

// Stop cancels all loops without releasing leases (shutdown is non-destructive:
// the lease simply expires so another node takes over).
func (e *LeaseElector) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for n, lp := range e.loops {
		lp.cancel()
		delete(e.loops, n)
	}
}

// run renews every RenewPeriod; the first step was done by Sync.
func (e *LeaseElector) run(ctx context.Context, name string, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(e.RenewPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.step(ctx, name)
		}
	}
}

func (e *LeaseElector) step(ctx context.Context, name string) {
	was := e.IsLeader(name)
	ok, err := TryAcquireOrRenew(ctx, e.Client, e.Namespace, LeasePrefix+name, e.Identity, e.LeaseDuration, e.Now())
	if err != nil && ctx.Err() == nil {
		e.Log.Error(err, "gateway lease", "egressnat", name)
		if e.Metrics != nil {
			e.Metrics.leaseFailures.WithLabelValues(name).Inc()
		}
	}
	e.mu.Lock()
	if ctx.Err() != nil {
		e.mu.Unlock()
		return
	}
	if ok {
		e.lastOK[name] = e.Now()
	}
	e.mu.Unlock()
	now := e.IsLeader(name)
	e.noteLeadership(name, now)
	if now != was && e.OnChange != nil {
		e.OnChange()
	}
}

// noteLeadership counts a flip of the leadership of an egress as seen by the
// loop (also an expiry noticed lazily after failed renewals).
func (e *LeaseElector) noteLeadership(name string, leader bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, running := e.loops[name]; !running {
		return // stopped meanwhile: Sync accounted for it
	}
	if e.led == nil {
		e.led = map[string]bool{}
	}
	if e.led[name] == leader {
		return
	}
	e.led[name] = leader
	if e.Metrics != nil {
		ev := gwLost
		if leader {
			ev = gwAcquired
		}
		e.Metrics.gwTransitions.WithLabelValues(name, ev).Inc()
	}
}
