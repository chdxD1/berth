// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/chdxD1/berth/internal/cni"
	"github.com/chdxD1/berth/internal/cniplugin"
)

const prevRes = `{"cniVersion":"1.0.0","ips":[{"address":"10.244.1.5/24"},{"address":"fd00:10::5/64"}]}`

type cniEnv struct {
	*env
	reg   *cni.Registry
	sock  string
	syncs chan struct{}
}

// newCNIEnv runs the agent's CNI server on a unix socket; every Trigger runs
// a sync in the background (like the controller's work queue). api is what a
// direct API read returns (the cache may not have the pod yet).
func newCNIEnv(t *testing.T, api client.Reader, objs ...client.Object) *cniEnv {
	e, reg := regEnv(t, objs...)
	ce := &cniEnv{env: e, reg: reg, sock: filepath.Join(t.TempDir(), "cni.sock"), syncs: make(chan struct{}, 100)}
	e.clk = time.Now()
	e.r.Now = time.Now
	reg.Now = time.Now
	e.r.TriggerFn = func() {
		go func() {
			_, _ = e.r.Reconcile(context.Background(), syncKey)
			ce.syncs <- struct{}{}
		}()
	}
	srv := &CNIServer{R: e.r, Cache: e.c, API: api, Registry: reg, Socket: ce.sock, Log: logr.Discard(), DelWait: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Start(ctx) }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(ce.sock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ce
}

func (ce *cniEnv) plugin(cmd, cid, name, uid, extra string) (int, string) {
	var out bytes.Buffer
	p := &cniplugin.Plugin{Stdout: &out}
	conf := `{"cniVersion":"1.0.0","name":"kindnet","type":"berth","socket":"` + ce.sock + `","timeout":"3s"` + extra + `,"prevResult":` + prevRes + `}`
	rc := p.Run(cniplugin.Env{Command: cmd, ContainerID: cid, IfName: "eth0", Args: "K8S_POD_NAMESPACE=default;K8S_POD_NAME=" + name + ";K8S_POD_UID=" + uid}, []byte(conf))
	return rc, out.String()
}

func apiWith(t *testing.T, objs ...client.Object) client.Reader {
	return fake.NewClientBuilder().WithScheme(scheme(t)).WithObjects(objs...).Build()
}

func TestCNIAddSelectedWaitsForTheDataplane(t *testing.T) {
	// the informer cache does not know the pod yet; the API server does
	p := pod("p1", "n1", "", web)
	p.UID = "u1"
	p.Status = corev1.PodStatus{Phase: corev1.PodPending}
	ce := newCNIEnv(t, apiWith(t, p, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}), baseObjs()...)
	rc, out := ce.plugin("ADD", "c1", "p1", "u1", "")
	if rc != 0 || out != prevRes {
		t.Fatalf("rc=%d out=%s", rc, out)
	}
	// by the time ADD returned, the applied dataplane holds the pod's addresses
	st := ce.r.Applied()
	f4, f6 := famState(t, st, "web", 4), famState(t, st, "web", 6)
	if len(f4.LocalPodIPs) != 1 || f4.LocalPodIPs[0] != ip("10.244.1.5") || len(f6.LocalPodIPs) != 1 {
		t.Fatalf("not applied before the answer: %+v %+v", f4, f6)
	}
	if len(f4.ActiveBlocks) != 1 || len(f6.ActiveBlocks) != 1 {
		t.Fatalf("a block per family must be claimed during ADD: %+v %+v", f4, f6)
	}
	if r, ok := ce.reg.Get("c1"); !ok || r.UID != "u1" || r.Labels["app"] != "web" {
		t.Fatalf("registration %+v", r)
	}
	// CHECK: registered and present
	if rc, out := ce.plugin("CHECK", "c1", "p1", "u1", ""); rc != 0 {
		t.Fatalf("CHECK %d %s", rc, out)
	}
	// DEL (twice: idempotent): unregistered, addresses leave the dataplane
	for i := 0; i < 2; i++ {
		if rc, _ := ce.plugin("DEL", "c1", "p1", "u1", ""); rc != 0 {
			t.Fatal("DEL")
		}
	}
	if r, _ := ce.reg.Get("c1"); r.Active() {
		t.Fatal("DEL must tombstone the registration")
	}
	deadline := time.Now().Add(3 * time.Second)
	for len(famState(t, ce.r.Applied(), "web", 4).LocalPodIPs) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("address not removed after DEL")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rc, _ := ce.plugin("CHECK", "c1", "p1", "u1", ""); rc == 0 {
		t.Fatal("CHECK after DEL must fail")
	}
}

func TestCNIAddUnselectedAnswersAtOnce(t *testing.T) {
	p := pod("db", "n1", "", map[string]string{"app": "db"})
	p.UID = "u9"
	ce := newCNIEnv(t, nil, append(baseObjs(), p)...)
	start := time.Now()
	rc, _ := ce.plugin("ADD", "c9", "db", "u9", "")
	if rc != 0 || time.Since(start) > time.Second {
		t.Fatalf("rc=%d after %v", rc, time.Since(start))
	}
	select {
	case <-ce.syncs:
		t.Fatal("an unselected pod must not wait for (or trigger) a sync")
	case <-time.After(100 * time.Millisecond):
	}
	if _, ok := ce.reg.Get("c9"); !ok {
		t.Fatal("unselected pods are registered too (selection may come later)")
	}
}

func TestCNIAddUnknownPodAndUIDMismatch(t *testing.T) {
	p := pod("p1", "n1", "", web)
	p.UID = "u-new"
	ce := newCNIEnv(t, apiWith(t), append(baseObjs(), p)...)
	if rc, out := ce.plugin("ADD", "c1", "nope", "x", ""); rc != 1 || !strings.Contains(out, `"code":100`) {
		t.Fatalf("unknown pod: %d %s", rc, out)
	}
	// a sandbox for an older pod with the same name: refused, not registered
	if rc, out := ce.plugin("ADD", "c2", "p1", "u-old", ""); rc != 1 || !strings.Contains(out, `"code":100`) {
		t.Fatalf("uid mismatch: %d %s", rc, out)
	}
	if _, ok := ce.reg.Get("c2"); ok {
		t.Fatal("must not register")
	}
}

func TestCNIGCRemovesStaleRegistrations(t *testing.T) {
	ce := newCNIEnv(t, nil, baseObjs()...)
	_, _ = ce.reg.Add(cni.Registration{ContainerID: "keep", UID: "u1", Namespace: "default", Name: "a"})
	_, _ = ce.reg.Add(cni.Registration{ContainerID: "stale", UID: "u2", Namespace: "default", Name: "b"})
	var out bytes.Buffer
	p := &cniplugin.Plugin{Stdout: &out}
	conf := `{"cniVersion":"1.1.0","name":"kindnet","type":"berth","socket":"` + ce.sock + `","cni.dev/valid-attachments":[{"containerID":"keep","ifname":"eth0"}]}`
	if rc := p.Run(cniplugin.Env{Command: "GC"}, []byte(conf)); rc != 0 {
		t.Fatal("GC")
	}
	if r, _ := ce.reg.Get("keep"); !r.Active() {
		t.Fatal("valid attachment removed")
	}
	if r, _ := ce.reg.Get("stale"); r.Active() {
		t.Fatal("stale attachment kept")
	}
}

func TestCNIAddTimesOutWithoutSync(t *testing.T) {
	p := pod("p1", "n1", "", web)
	p.UID = "u1"
	ce := newCNIEnv(t, nil, append(baseObjs(), p)...)
	ce.r.TriggerFn = func() {} // the agent's sync loop is stuck
	start := time.Now()
	rc, out := ce.plugin("ADD", "c1", "p1", "u1", `,"timeout":"300ms"`)
	if rc != 1 || !strings.Contains(out, `"code":11`) || time.Since(start) > 2*time.Second {
		t.Fatalf("rc=%d out=%s after %v", rc, out, time.Since(start))
	}
}
