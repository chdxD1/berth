// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"fmt"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/cnichain"
	"github.com/chdxD1/berth/internal/dataplane"
)

// Options are the agent's optional components.
type Options struct {
	// CNISocket is where the CNI plugin reaches the agent ("" disables the
	// server). RegistryDir persists the plugin's registrations.
	CNISocket   string
	RegistryDir string
	// Hold (onUnavailable: Hold); HoldQueue 0 disables the listener (held
	// packets are then dropped by the kernel).
	HoldQueue   uint16
	HoldTimeout time.Duration
	HoldMax     int
	// Chain installs the plugin (nil or mode off: nothing).
	Chain *cnichain.Installer
}

// AddToScheme registers every type the agent uses.
func AddToScheme(s *runtime.Scheme) error {
	for _, f := range []func(*runtime.Scheme) error{corev1.AddToScheme, coordv1.AddToScheme, egressv1.AddToScheme} {
		if err := f(s); err != nil {
			return err
		}
	}
	return nil
}

// CacheOptions restricts the agent's informers: only pods on this node and
// leases only in the agent namespace. All nodes are cached because every
// node's InternalIPs are excluded from NAT.
func CacheOptions(cfg Config) cache.Options {
	return cache.Options{ByObject: map[client.Object]cache.ByObject{
		&corev1.Pod{}:    {Field: fields.OneTermEqualSelector("spec.nodeName", cfg.NodeName)},
		&coordv1.Lease{}: {Namespaces: map[string]cache.Config{cfg.Namespace: {}}},
	}}
}

// syncKey is the single work-queue key all events collapse into.
var syncKey = reconcile.Request{}

// Setup wires the agent reconciler (watches, election, periodic requeue) and
// the optional CNI / hold / chain components.
func Setup(mgr ctrl.Manager, cfg Config, dp dataplane.Dataplane, opts Options) error {
	trigger := make(chan event.GenericEvent, 1)
	poke := func() {
		select {
		case trigger <- event.GenericEvent{Object: &corev1.Node{}}:
		default:
		}
	}
	logger := mgr.GetLogger().WithName("agent")
	nm := newNodeMetrics()
	if err := nm.register(metrics.Registry); err != nil {
		return err
	}
	elector := &LeaseElector{
		Client: mgr.GetClient(), Namespace: cfg.Namespace, Identity: cfg.NodeName,
		Log:      mgr.GetLogger().WithName("election"),
		OnChange: poke, Metrics: nm,
	}
	if err := mgr.Add(shutdownHook{func() { elector.Stop() }}); err != nil {
		return err
	}
	r := &Reconciler{
		Client: mgr.GetClient(), Cfg: cfg, DP: dp, Elector: elector,
		Recorder: mgr.GetEventRecorderFor("berth-agent"), APIReader: mgr.GetAPIReader(), TriggerFn: poke, M: nm,
	}
	reg, errs := cni.OpenRegistry(opts.RegistryDir)
	for _, err := range errs {
		logger.Error(err, "loading CNI registrations")
	}
	if n := len(reg.Snapshot()); n > 0 {
		logger.Info("loaded CNI registrations", "count", n, "dir", opts.RegistryDir)
	}
	r.Registry = reg
	if opts.HoldQueue != 0 {
		h := &Holder{Queue: opts.HoldQueue, Timeout: opts.HoldTimeout, Max: opts.HoldMax, Log: logger.WithName("hold"), Trigger: poke}
		r.OnApplied = h.SetState
		if err := mgr.Add(h); err != nil {
			return err
		}
	}
	if opts.CNISocket != "" {
		srv := &CNIServer{R: r, Cache: mgr.GetClient(), API: mgr.GetAPIReader(), Registry: reg, Socket: opts.CNISocket,
			Log: logger.WithName("cni"), CacheSynced: mgr.GetCache().WaitForCacheSync}
		if err := mgr.Add(srv); err != nil {
			return err
		}
	}
	if opts.Chain != nil && opts.Chain.Mode != cnichain.ModeOff {
		ch := opts.Chain
		ch.Log = logger.WithName("cni-chain")
		ch.OnReassert = func(_ string, gap time.Duration) { ObserveChainReassert(gap.Seconds()) }
		if err := mgr.Add(runnableFunc(ch.Run)); err != nil {
			return err
		}
	}
	toSync := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{syncKey}
	})
	// Own node: any change (labels -> gateway eligibility, addresses -> tunnel endpoint).
	// Other nodes: only creation, deletion and address changes matter
	// (exclusion list); ignore their frequent status heartbeats.
	nodeFilter := predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectNew.GetName() == cfg.NodeName {
				return true
			}
			o, ok1 := e.ObjectOld.(*corev1.Node)
			n, ok2 := e.ObjectNew.(*corev1.Node)
			return !ok1 || !ok2 || !equality.Semantic.DeepEqual(o.Status.Addresses, n.Status.Addresses)
		},
	}
	err := ctrl.NewControllerManagedBy(mgr).
		Named("agent-sync").
		Watches(&egressv1.EgressNAT{}, toSync).
		Watches(&egressv1.PortBlock{}, toSync).
		Watches(&corev1.Pod{}, toSync).
		Watches(&corev1.Namespace{}, toSync).
		Watches(&corev1.Node{}, toSync, builder.WithPredicates(nodeFilter)).
		WatchesRawSource(source.Channel(trigger, toSync)).
		Complete(r)
	if err != nil {
		return fmt.Errorf("agent controller: %w", err)
	}
	return nil
}

// runnableFunc runs fn as a manager Runnable outside leader election.
type runnableFunc func(context.Context) error

func (f runnableFunc) Start(ctx context.Context) error { return f(ctx) }

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (runnableFunc) NeedLeaderElection() bool { return false }

// shutdownHook is a Runnable that runs fn when the manager stops.
type shutdownHook struct{ fn func() }

func (s shutdownHook) Start(ctx context.Context) error {
	<-ctx.Done()
	s.fn()
	return nil
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (shutdownHook) NeedLeaderElection() bool { return false }
