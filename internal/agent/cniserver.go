// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	egressv1 "github.com/chdxD1/berth/api/v1alpha1"
	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/cni/wire"
	"github.com/chdxD1/berth/internal/dataplane"
)

// CNIServer answers the berth CNI plugin on a unix socket. An ADD of a
// selected pod is answered only after the node's dataplane holds the rules
// that decide the pod's egress traffic (its address is in the egress' pod
// set: SNAT with an active block, or the onUnavailable guard).
type CNIServer struct {
	R        *Reconciler
	Cache    client.Reader // informer-backed
	API      client.Reader // direct API reads (the informer may lag behind a new pod)
	Registry *cni.Registry
	Socket   string
	Log      logr.Logger
	// CacheSynced blocks until the informers have synced (nil: no wait).
	CacheSynced func(ctx context.Context) bool
	// DelWait bounds how long DEL waits for the dataplane (never fails).
	DelWait time.Duration
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (*CNIServer) NeedLeaderElection() bool { return false }

// Start implements manager.Runnable.
func (s *CNIServer) Start(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.Socket), 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.Socket) // stale socket of a previous agent process
	l, err := net.Listen("unix", s.Socket)
	if err != nil {
		return err
	}
	_ = os.Chmod(s.Socket, 0o600)
	mux := http.NewServeMux()
	mux.HandleFunc(wire.Path, s.handle)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	s.Log.Info("serving the CNI plugin", "socket", s.Socket)
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type httpErr struct {
	code int
	msg  string
}

func (e httpErr) Error() string { return e.msg }

func (s *CNIServer) handle(w http.ResponseWriter, r *http.Request) {
	var req wire.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeResp(w, http.StatusBadRequest, wire.Response{Message: err.Error()})
		return
	}
	start := time.Now()
	var resp wire.Response
	var err error
	switch req.Command {
	case "ADD":
		resp, err = s.add(r.Context(), req)
	case "DEL":
		resp, err = s.del(r.Context(), req)
	case "CHECK":
		resp, err = s.check(r.Context(), req)
	case "GC":
		resp, err = s.gc(r.Context(), req)
	default:
		err = httpErr{http.StatusBadRequest, "unknown command " + req.Command}
	}
	code := http.StatusOK
	result := "ok"
	if err != nil {
		code = http.StatusInternalServerError
		var he httpErr
		if errors.As(err, &he) {
			code = he.code
		} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			code = http.StatusServiceUnavailable
		}
		resp.Message = err.Error()
		result = "error"
		if code == http.StatusServiceUnavailable {
			result = "timeout" // the dataplane did not cover the pod in time
		}
	}
	cniRequests.WithLabelValues(req.Command, result).Inc()
	s.Log.Info("cni "+req.Command, "pod", req.Namespace+"/"+req.Name, "container", short(req.ContainerID), "ips", req.IPs,
		"selected", resp.Selected, "egresses", resp.Egresses, "ms", time.Since(start).Milliseconds(), "result", result, "error", resp.Message)
	writeResp(w, code, resp)
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func writeResp(w http.ResponseWriter, code int, resp wire.Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *CNIServer) waitCache(ctx context.Context) error {
	if s.CacheSynced != nil && !s.CacheSynced(ctx) {
		return httpErr{http.StatusServiceUnavailable, "agent informers not synced yet"}
	}
	return nil
}

// lookupPod reads the pod from the cache, falling back to the API server when
// the cache does not have it (yet) or has an older pod with the same name.
func (s *CNIServer) lookupPod(ctx context.Context, ns, name, uid string) (*corev1.Pod, error) {
	var p corev1.Pod
	err := s.Cache.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &p)
	if err == nil && (uid == "" || string(p.UID) == uid) {
		return &p, nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, httpErr{http.StatusServiceUnavailable, "reading the pod from the cache: " + err.Error()}
	}
	if s.API == nil {
		return nil, httpErr{http.StatusServiceUnavailable, "pod not in the cache yet"}
	}
	p = corev1.Pod{}
	if err := s.API.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, httpErr{http.StatusNotFound, fmt.Sprintf("pod %s/%s not found", ns, name)}
		}
		return nil, httpErr{http.StatusServiceUnavailable, "reading the pod from the API server: " + err.Error()}
	}
	if uid != "" && string(p.UID) != uid {
		return nil, httpErr{http.StatusNotFound, fmt.Sprintf("pod %s/%s has UID %s, the sandbox is for %s", ns, name, p.UID, uid)}
	}
	return &p, nil
}

func (s *CNIServer) nsLabels(ctx context.Context, ns string) (map[string]string, error) {
	var n corev1.Namespace
	err := s.Cache.Get(ctx, client.ObjectKey{Name: ns}, &n)
	if apierrors.IsNotFound(err) && s.API != nil {
		err = s.API.Get(ctx, client.ObjectKey{Name: ns}, &n)
	}
	if err != nil {
		return nil, httpErr{http.StatusServiceUnavailable, "reading namespace " + ns + ": " + err.Error()}
	}
	if n.Labels == nil {
		return map[string]string{}, nil
	}
	return n.Labels, nil
}

type egressFamily struct {
	egress string
	fam    int
}

// selecting returns the (egress, family) pairs that select the pod and have
// an egress IP of a family the pod has an address of (valid egresses only,
// exactly as the reconciler evaluates them).
func (s *CNIServer) selecting(ctx context.Context, podLabels, nsLabels map[string]string, ips []netip.Addr) ([]egressFamily, map[string]*egressv1.EgressNAT, error) {
	var list egressv1.EgressNATList
	if err := s.Cache.List(ctx, &list); err != nil {
		return nil, nil, httpErr{http.StatusServiceUnavailable, "listing EgressNATs: " + err.Error()}
	}
	var out []egressFamily
	byName := map[string]*egressv1.EgressNAT{}
	for i := range list.Items {
		e := &list.Items[i]
		if e.DeletionTimestamp != nil || e.Spec.Validate() != nil {
			continue
		}
		ok, err := selects(e, podLabels, nsLabels, true)
		if err != nil || !ok {
			continue
		}
		eips, _ := e.Spec.ParseEgressIPs()
		for fam := range eips {
			for _, ip := range ips {
				if egressv1.FamilyOf(ip) == fam {
					out = append(out, egressFamily{e.Name, famNum(fam)})
					byName[e.Name] = e
					break
				}
			}
		}
	}
	return out, byName, nil
}

func (s *CNIServer) add(ctx context.Context, req wire.Request) (wire.Response, error) {
	if req.ContainerID == "" || req.Namespace == "" || req.Name == "" {
		return wire.Response{}, httpErr{http.StatusBadRequest, "container id, pod namespace and name are required"}
	}
	var ips []netip.Addr
	for _, raw := range req.IPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return wire.Response{}, httpErr{http.StatusBadRequest, "invalid pod IP " + raw}
		}
		ips = append(ips, ip.Unmap())
	}
	if err := s.waitCache(ctx); err != nil {
		return wire.Response{}, err
	}
	pod, err := s.lookupPod(ctx, req.Namespace, req.Name, req.UID)
	if err != nil {
		return wire.Response{}, err
	}
	nl, err := s.nsLabels(ctx, req.Namespace)
	if err != nil {
		return wire.Response{}, err
	}
	seq, err := s.Registry.Add(cni.Registration{ContainerID: req.ContainerID, IfName: req.IfName, Namespace: pod.Namespace,
		Name: pod.Name, UID: string(pod.UID), IPs: ips, Labels: pod.Labels, NSLabels: nl})
	if err != nil {
		return wire.Response{}, fmt.Errorf("registering the sandbox: %w", err)
	}
	sel, byName, err := s.selecting(ctx, pod.Labels, nl, ips)
	if err != nil {
		return wire.Response{}, err
	}
	if len(sel) == 0 {
		return wire.Response{Selected: false}, nil
	}
	start := time.Now()
	s.R.Trigger()
	st, err := s.R.WaitSynced(ctx, seq)
	waited := time.Since(start)
	cniAddWait.Observe(waited.Seconds())
	resp := wire.Response{Selected: true, WaitedMs: waited.Milliseconds()}
	if err != nil {
		return resp, httpErr{http.StatusServiceUnavailable, "timed out waiting for the dataplane: " + err.Error()}
	}
	for _, ef := range sel {
		f, ok := familyOf(st, ef.egress, ef.fam)
		covered := false
		for _, ip := range ips {
			if famOfAddr(ip) == ef.fam && ok && containsAddr(f.LocalPodIPs, ip) {
				covered = true
			}
		}
		if !covered {
			return resp, httpErr{http.StatusServiceUnavailable, fmt.Sprintf("egress %s IPv%d: the pod's address is not in the applied dataplane yet", ef.egress, ef.fam)}
		}
		resp.Egresses = append(resp.Egresses, wire.EgressStatus{Egress: ef.egress, Family: ef.fam, ActiveBlocks: len(f.ActiveBlocks),
			OnUnavailable: string(byName[ef.egress].Spec.EffectiveOnUnavailable())})
	}
	return resp, nil
}

func famOfAddr(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

func containsAddr(l []netip.Addr, a netip.Addr) bool {
	for _, x := range l {
		if x == a {
			return true
		}
	}
	return false
}

func familyOf(st dataplane.State, egress string, fam int) (dataplane.FamilyState, bool) {
	for _, e := range st.Egresses {
		if e.Name != egress {
			continue
		}
		for _, f := range e.Families {
			if f.Family == fam {
				return f, true
			}
		}
	}
	return dataplane.FamilyState{}, false
}

func (s *CNIServer) del(ctx context.Context, req wire.Request) (wire.Response, error) {
	reg, found, seq := s.Registry.Delete(req.ContainerID)
	if !found || len(reg.IPs) == 0 {
		return wire.Response{}, nil
	}
	// Remove the addresses from the dataplane (the reconciler then deletes
	// their conntrack entries for our egress IPs); never fail a teardown.
	s.R.Trigger()
	wait := s.DelWait
	if wait <= 0 {
		wait = 5 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if _, err := s.R.WaitSynced(wctx, seq); err != nil {
		return wire.Response{Message: "unregistered; dataplane update pending"}, nil
	}
	return wire.Response{}, nil
}

func (s *CNIServer) check(ctx context.Context, req wire.Request) (wire.Response, error) {
	reg, ok := s.Registry.Get(req.ContainerID)
	if !ok || !reg.Active() {
		return wire.Response{}, httpErr{http.StatusConflict, "sandbox not registered with the berth agent"}
	}
	nl := reg.NSLabels
	if l, err := s.nsLabels(ctx, reg.Namespace); err == nil {
		nl = l
	}
	labels := reg.Labels
	if p, err := s.lookupPod(ctx, reg.Namespace, reg.Name, reg.UID); err == nil {
		labels = p.Labels
	}
	sel, _, err := s.selecting(ctx, labels, nl, reg.IPs)
	if err != nil {
		return wire.Response{}, err
	}
	st := s.R.Applied()
	for _, ef := range sel {
		f, ok := familyOf(st, ef.egress, ef.fam)
		for _, ip := range reg.IPs {
			if famOfAddr(ip) == ef.fam && (!ok || !containsAddr(f.LocalPodIPs, ip)) {
				return wire.Response{Selected: true}, httpErr{http.StatusConflict, fmt.Sprintf("egress %s IPv%d: %s not in the dataplane", ef.egress, ef.fam, ip)}
			}
		}
	}
	return wire.Response{Selected: len(sel) > 0}, nil
}

func (s *CNIServer) gc(_ context.Context, req wire.Request) (wire.Response, error) {
	valid := map[string]bool{}
	for _, a := range req.ValidAttachments {
		valid[a.ContainerID] = true
	}
	n := 0
	for _, reg := range s.Registry.Snapshot() {
		if reg.Active() && !valid[reg.ContainerID] {
			s.Registry.Delete(reg.ContainerID)
			n++
		}
	}
	if n > 0 {
		s.R.Trigger()
	}
	return wire.Response{Message: fmt.Sprintf("%d stale registrations removed", n)}, nil
}
