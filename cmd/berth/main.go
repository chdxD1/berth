// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Command berth is the single binary of the berth project.
//
//	berth agent      [flags]   per-node agent (DaemonSet, hostNetwork)
//	berth controller [flags]   central controller (Deployment)
//	berth cleanup    [flags]   remove everything the Linux dataplane created on this host
//	                              and the CNI chain entry + plugin binary (see docs/cni-chaining.md)
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/chdxD1/berth/internal/agent"
	"github.com/chdxD1/berth/internal/cni/wire"
	"github.com/chdxD1/berth/internal/cnichain"
	"github.com/chdxD1/berth/internal/controller"
	"github.com/chdxD1/berth/internal/dataplane"
	"github.com/chdxD1/berth/internal/divert"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "agent":
		err = runAgent(os.Args[2:])
	case "controller":
		err = runController(os.Args[2:])
	case "cleanup":
		err = runCleanup(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: berth <agent|controller|cleanup> [flags]")
	os.Exit(2)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func runAgent(args []string) error {
	cfg := agent.DefaultConfig()
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	var tunnelFamily, dpKind, metricsAddr, probeAddr, markMask, snatMark string
	var tunnelPort uint
	var metricsSecure bool
	var chainMode, confDir, binDir, pluginSrc, socket, entrySocket, regDir, failPolicy string
	var pluginTimeout, holdTimeout time.Duration
	var holdQueue uint
	var holdMax int
	var bpfDivert, bpfDivertDevs, bpfDivertAheadOf string
	fs.StringVar(&cfg.NodeName, "node-name", os.Getenv("NODE_NAME"), "name of this node (env NODE_NAME)")
	fs.StringVar(&cfg.Namespace, "namespace", envOr("POD_NAMESPACE", "berth-system"), "namespace for gateway leases and of the agent pod (env POD_NAMESPACE)")
	fs.StringVar(&cfg.PodName, "pod-name", os.Getenv("POD_NAME"), "the agent's own pod, annotated with the announce mode Service egresses it steers (env POD_NAME; empty: not reported)")
	fs.StringVar(&tunnelFamily, "tunnel-family", "auto", "address family of the VXLAN tunnel that carries return traffic from the gateway to this node: ipv4|ipv6 use the node's first InternalIP of that family, auto its first InternalIP")
	fs.UintVar(&tunnelPort, "tunnel-port", uint(dataplane.DefaultTunnelPort), "UDP port of that tunnel; the same on every node and different from the port of the CNI's own VXLAN or Geneve device")
	fs.StringVar(&dpKind, "dataplane", "fake", "dataplane implementation: fake|linux")
	fs.StringVar(&markMask, "fwmark-mask", fmt.Sprintf("%#x", dataplane.DefaultMarkMask),
		"contiguous fwmark mask reserved for gateway steering (must not overlap marks used by kube-proxy/CNI)")
	fs.StringVar(&snatMark, "snat-mark", "0", "fwmark bits set on packets that leave with an egress IP as source (0: none). Calico's eBPF dataplane needs 0x03000000, see docs/calico-ebpf.md")
	fs.DurationVar(&cfg.SyncPeriod, "sync-period", cfg.SyncPeriod, "periodic sync interval")
	fs.DurationVar(&cfg.ResyncPeriod, "resync-period", cfg.ResyncPeriod, "force a dataplane Apply at least this often")
	fs.Float64Var(&cfg.GrowThreshold, "grow-threshold", cfg.GrowThreshold, "claim another block when usage/capacity of active blocks reaches this")
	fs.Float64Var(&cfg.ShrinkThreshold, "shrink-threshold", cfg.ShrinkThreshold, "drain a block when the others would stay below this utilization")
	fs.DurationVar(&cfg.DrainGrace, "drain-grace", cfg.DrainGrace, "minimum time a block drains before it is released")
	fs.IntVar(&cfg.MaxClaimTries, "max-claim-attempts", cfg.MaxClaimTries, "Create attempts per claim step")
	fs.DurationVar(&cfg.SteerGrace, "steer-grace", cfg.SteerGrace, "announce mode Service: keep steering an egress IP this long after the node stopped being eligible or the address stopped being assigned")
	fs.StringVar(&metricsAddr, "metrics-bind-address", "127.0.0.1:9811", "metrics endpoint (0 disables). Prometheus must reach it: bind the node's InternalIP, e.g. $(HOST_IP):9811 (see docs/monitoring.md)")
	fs.BoolVar(&metricsSecure, "metrics-secure", false, "serve metrics over HTTPS (self-signed certificate) and require a bearer token that is authorized to GET /metrics (TokenReview + SubjectAccessReview)")
	fs.StringVar(&probeAddr, "health-probe-bind-address", ":9810", "health/readiness probe endpoint")
	fs.StringVar(&chainMode, "cni-chain", cnichain.ModeOff, "CNI chain plugin installation: off | native (copy the plugin binary only; the CNI's own configuration lists it) | auto (binary + append the plugin to the active conflist and re-assert it)")
	fs.StringVar(&confDir, "cni-conf-dir", "/host/etc/cni/net.d", "host CNI configuration directory as mounted into the agent")
	fs.StringVar(&binDir, "cni-bin-dir", "/host/opt/cni/bin", "host CNI binary directory as mounted into the agent")
	fs.StringVar(&pluginSrc, "cni-plugin-binary", "/usr/local/bin/berth-cni", "the plugin binary to install")
	fs.StringVar(&socket, "cni-socket", wire.DefaultSocket, "unix socket the CNI plugin talks to (empty disables)")
	fs.StringVar(&entrySocket, "cni-entry-socket", wire.DefaultSocket, "socket path as seen by the plugin on the host (written into the conflist entry in auto mode)")
	fs.StringVar(&regDir, "cni-state-dir", "/run/berth/registrations", "where CNI registrations are persisted (survive agent restarts)")
	fs.StringVar(&failPolicy, "cni-failure-policy", "Fail", "failurePolicy written into the conflist entry (auto mode): Fail | Ignore")
	fs.DurationVar(&pluginTimeout, "cni-timeout", 10*time.Second, "timeout written into the conflist entry (auto mode)")
	fs.UintVar(&holdQueue, "hold-queue-num", uint(dataplane.DefaultHoldQueue), "nfqueue number for onUnavailable: Hold (0 disables the listener: held packets are dropped)")
	fs.DurationVar(&holdTimeout, "hold-timeout", 2*time.Second, "held packets not released within this time are dropped")
	fs.IntVar(&holdMax, "hold-max", 1024, "maximum number of held packets (kernel queue length and agent bound); more are dropped")
	fs.StringVar(&bpfDivert, "bpf-divert", "off", "tcx divert for CNIs whose eBPF datapath bypasses netfilter (Cilium eBPF host routing, netkit; see docs/cilium-ebpf.md): off | on. on needs Linux >= 6.6 (tcx) and the host's /sys/fs/bpf mounted; the agent does not start without them")
	fs.StringVar(&bpfDivertDevs, "bpf-divert-devices", "", "comma-separated devices the divert program is attached to (default: the devices of the IPv4 and IPv6 default routes, re-evaluated on every resync)")
	fs.StringVar(&bpfDivertAheadOf, "bpf-divert-ahead-of", strings.Join(divert.DefaultAheadOf, ","), "comma-separated glob patterns of tcx program names (the CNI's) the divert program must run before; it is attached directly before the first of them (at the head of the chain when there is none) and re-attached when one gets in front of it. Other programs, e.g. OBI/Beyla's, may run before it")
	zo := zap.Options{Development: false}
	zo.BindFlags(fs)
	_ = fs.Parse(args)
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zo)))
	if bpfDivert != "off" && bpfDivert != "on" {
		return fmt.Errorf("invalid --bpf-divert %q (off|on)", bpfDivert)
	}
	if bpfDivert == "on" && dpKind != "linux" {
		return fmt.Errorf("--bpf-divert=on needs --dataplane=linux")
	}
	switch chainMode {
	case cnichain.ModeOff, cnichain.ModeNative, cnichain.ModeAuto:
	default:
		return fmt.Errorf("invalid --cni-chain %q (off|native|auto)", chainMode)
	}
	if failPolicy != "Fail" && failPolicy != "Ignore" {
		return fmt.Errorf("invalid --cni-failure-policy %q (Fail|Ignore)", failPolicy)
	}
	if holdQueue > 65535 {
		return fmt.Errorf("invalid --hold-queue-num %d", holdQueue)
	}

	if cfg.NodeName == "" {
		return fmt.Errorf("--node-name or NODE_NAME is required")
	}
	switch tunnelFamily {
	case "auto":
	case "ipv4":
		cfg.TunnelFamily = 4
	case "ipv6":
		cfg.TunnelFamily = 6
	default:
		return fmt.Errorf("invalid --tunnel-family %q: want auto, ipv4 or ipv6", tunnelFamily)
	}
	if tunnelPort == 0 || tunnelPort > 65535 {
		return fmt.Errorf("invalid --tunnel-port %d", tunnelPort)
	}
	var devs []string
	for _, d := range strings.Split(bpfDivertDevs, ",") {
		if d = strings.TrimSpace(d); d != "" {
			devs = append(devs, d)
		}
	}
	var aheadOf []string
	for _, pat := range strings.Split(bpfDivertAheadOf, ",") {
		if pat = strings.TrimSpace(pat); pat == "" {
			continue
		}
		if _, err := filepath.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid --bpf-divert-ahead-of pattern %q: %w", pat, err)
		}
		aheadOf = append(aheadOf, pat)
	}
	if aheadOf == nil {
		aheadOf = []string{} // empty flag: no program is treated as the CNI's
	}
	dp, err := newDataplane(dpKind, markMask, snatMark, uint16(holdQueue), uint16(tunnelPort), bpfDivert == "on", devs, aheadOf)
	if err != nil {
		return err
	}
	opts := agent.Options{CNISocket: socket, RegistryDir: regDir, HoldQueue: uint16(holdQueue), HoldTimeout: holdTimeout, HoldMax: holdMax}
	if dpKind != "linux" {
		opts.HoldQueue = 0
	}
	if chainMode != cnichain.ModeOff {
		opts.Chain = &cnichain.Installer{Mode: chainMode, ConfDir: confDir, BinDir: binDir, PluginSrc: pluginSrc,
			Entry: map[string]any{"type": cnichain.PluginType, "socket": entrySocket, "timeout": pluginTimeout.String(), "failurePolicy": failPolicy}}
	}

	scheme := runtime.NewScheme()
	if err := agent.AddToScheme(scheme); err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsOptions(metricsAddr, metricsSecure),
		HealthProbeBindAddress: probeAddr,
		Cache:                  agent.CacheOptions(cfg),
		// Do not block shutdown on slow reconciles; nothing destructive happens on exit.
		GracefulShutdownTimeout: durPtr(10 * time.Second),
	})
	if err != nil {
		return err
	}
	if err := agent.Setup(mgr, cfg, dp, opts); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	ctrl.Log.Info("starting agent", "node", cfg.NodeName, "dataplane", dpKind, "tunnelFamily", tunnelFamily, "tunnelPort", tunnelPort, "cniChain", chainMode, "cniSocket", socket, "holdQueue", opts.HoldQueue, "bpfDivert", bpfDivert)
	return mgr.Start(ctrl.SetupSignalHandler())
}

func runController(args []string) error {
	fs := flag.NewFlagSet("controller", flag.ExitOnError)
	var metricsAddr, probeAddr string
	var leaderElect, metricsSecure bool
	ns := envOr("POD_NAMESPACE", "berth-system")
	fs.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "metrics endpoint (0 disables)")
	fs.BoolVar(&metricsSecure, "metrics-secure", false, "serve metrics over HTTPS (self-signed certificate) and require a bearer token that is authorized to GET /metrics (TokenReview + SubjectAccessReview)")
	fs.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "health/readiness probe endpoint")
	fs.BoolVar(&leaderElect, "leader-elect", false, "enable leader election (for replicas > 1)")
	fs.StringVar(&ns, "namespace", ns, "namespace for the controller's leader election lease, the Services of announce mode Service and the agent pods (env POD_NAMESPACE)")
	zo := zap.Options{Development: false}
	zo.BindFlags(fs)
	_ = fs.Parse(args)
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zo)))

	scheme := runtime.NewScheme()
	if err := controller.AddToScheme(scheme); err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                     scheme,
		Metrics:                    metricsOptions(metricsAddr, metricsSecure),
		HealthProbeBindAddress:     probeAddr,
		LeaderElection:             leaderElect,
		LeaderElectionID:           "berth-controller",
		LeaderElectionNamespace:    ns,
		LeaderElectionResourceLock: "leases",
		Cache:                      controller.CacheOptions(ns),
	})
	if err != nil {
		return err
	}
	if err := controller.Setup(mgr, ns); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	ctrl.Log.Info("starting controller")
	return mgr.Start(ctrl.SetupSignalHandler())
}

// metricsOptions: plain HTTP on addr, or with secure HTTPS plus authentication
// and authorization of the scraper by the API server.
func metricsOptions(addr string, secure bool) metricsserver.Options {
	o := metricsserver.Options{BindAddress: addr}
	if secure {
		o.SecureServing = true
		o.FilterProvider = filters.WithAuthenticationAndAuthorization
	}
	return o
}

func durPtr(d time.Duration) *time.Duration { return &d }

func newDataplane(kind, markMask, snatMark string, holdQueue, tunnelPort uint16, bpfDivert bool, divertDevs, divertAheadOf []string) (dataplane.Dataplane, error) {
	if kind != "linux" {
		return dataplane.New(kind)
	}
	opt := dataplane.DefaultOptions()
	opt.HoldQueue = holdQueue
	opt.TunnelPort = tunnelPort
	m, err := strconv.ParseUint(markMask, 0, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid --fwmark-mask %q: %w", markMask, err)
	}
	opt.MarkMask = uint32(m)
	sm, err := strconv.ParseUint(snatMark, 0, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid --snat-mark %q: %w", snatMark, err)
	}
	opt.SNATMark = uint32(sm)
	opt.Divert = bpfDivert
	l, err := dataplane.NewLinuxWithOptions(opt)
	if err != nil {
		return nil, err
	}
	if !bpfDivert {
		// left over from a run with --bpf-divert=on: a program with stale
		// maps must not keep diverting (nothing is loaded for this)
		if had, err := divert.Remove(divert.DefaultPinRoot); err != nil {
			return nil, fmt.Errorf("removing the BPF divert left by an earlier run (--bpf-divert=off): %w", err)
		} else if had {
			ctrl.Log.Info("removed the BPF divert left by an earlier run with --bpf-divert=on", "pins", divert.DefaultPinRoot)
		}
		return l, nil
	}
	if divert.DefaultMark&opt.MarkMask != 0 {
		return nil, fmt.Errorf("--fwmark-mask %#x overlaps the divert mark %#x", opt.MarkMask, divert.DefaultMark)
	}
	d, err := divert.New(divert.Config{Devices: divertDevs, AheadOf: divertAheadOf, ReturnMark: opt.SNATMark, Registerer: metrics.Registry})
	if err != nil {
		return nil, fmt.Errorf("--bpf-divert=on: %w", err)
	}
	l.Divert = d
	ctrl.Log.Info("BPF divert loaded", "pins", divert.DefaultPinRoot, "devices", divertDevs, "aheadOf", divertAheadOf, "returnMark", fmt.Sprintf("%#x", opt.SNATMark))
	return l, nil
}

// runCleanup removes the Linux dataplane state (BPF divert links and pins, nft
// table, routes, rules and proxy entries with the agent's protocol, berth-*
// devices) from this host,
// and the CNI chain entry and plugin binary. It is deliberately not run on
// agent shutdown: a restarting agent must not interrupt traffic or let pods
// start ungated.
func runCleanup(args []string) error {
	fs := flag.NewFlagSet("cleanup", flag.ExitOnError)
	var doDP, doCNI bool
	var confDir, binDir string
	fs.BoolVar(&doDP, "dataplane", true, "remove the dataplane (BPF divert, nft table, routes, rules, devices)")
	fs.BoolVar(&doCNI, "cni", true, "remove the berth entry from every conflist in --cni-conf-dir and the plugin from --cni-bin-dir")
	fs.StringVar(&confDir, "cni-conf-dir", "/etc/cni/net.d", "CNI configuration directory (as seen by this process)")
	fs.StringVar(&binDir, "cni-bin-dir", "/opt/cni/bin", "CNI binary directory (as seen by this process)")
	zo := zap.Options{Development: false}
	zo.BindFlags(fs)
	_ = fs.Parse(args)
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zo)))
	if doCNI {
		if err := cnichain.Cleanup(confDir, binDir, os.Stdout); err != nil {
			return fmt.Errorf("CNI chain cleanup: %w", err)
		}
	}
	if !doDP {
		return nil
	}
	if had, err := divert.Remove(divert.DefaultPinRoot); err != nil {
		return fmt.Errorf("BPF divert cleanup: %w", err)
	} else if had {
		fmt.Println("berth BPF divert detached, pins under", divert.DefaultPinRoot, "removed")
	}
	dp, err := dataplane.NewLinux()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := dp.Cleanup(ctx); err != nil {
		return err
	}
	fmt.Println("berth dataplane removed (sysctls left as set)")
	return nil
}
