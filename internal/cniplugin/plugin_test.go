// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package cniplugin

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chdxD1/berth/internal/cni/wire"
)

const prev = `{"cniVersion":"1.0.0","interfaces":[{"name":"eth0","sandbox":"/var/run/netns/x"}],"ips":[{"address":"10.244.1.5/24","gateway":"10.244.1.1","interface":0},{"address":"fd00:10:244:1::5/64","interface":0}],"dns":{}}`

// fakeAgent serves the wire protocol on a unix socket.
type fakeAgent struct {
	mu     sync.Mutex
	reqs   []wire.Request
	status int
	delay  time.Duration
	sock   string
	srv    *http.Server
}

func newFakeAgent(t *testing.T) *fakeAgent {
	dir := t.TempDir()
	a := &fakeAgent{status: 200, sock: filepath.Join(dir, "cni.sock")}
	l, err := net.Listen("unix", a.sock)
	if err != nil {
		t.Fatal(err)
	}
	a.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req wire.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.mu.Lock()
		a.reqs = append(a.reqs, req)
		st, d := a.status, a.delay
		a.mu.Unlock()
		time.Sleep(d)
		w.WriteHeader(st)
		_ = json.NewEncoder(w).Encode(wire.Response{Selected: true, Message: "msg"})
	})}
	go func() { _ = a.srv.Serve(l) }()
	t.Cleanup(func() { _ = a.srv.Close() })
	return a
}

func conf(sock string, extra string) []byte {
	return []byte(`{"cniVersion":"1.0.0","name":"kindnet","type":"berth","socket":"` + sock + `"` + extra + `,"prevResult":` + prev + `}`)
}

func run(env Env, stdin []byte) (int, string, string) {
	var out, errb bytes.Buffer
	p := &Plugin{Stdout: &out, Stderr: &errb}
	rc := p.Run(env, stdin)
	return rc, out.String(), errb.String()
}

var k8sArgs = "IgnoreUnknown=1;K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=p1;K8S_POD_INFRA_CONTAINER_ID=abc;K8S_POD_UID=uid-1"

func addEnv() Env {
	return Env{Command: "ADD", ContainerID: "abc", Netns: "/var/run/netns/x", IfName: "eth0", Args: k8sArgs}
}

func TestAddPassesPrevResultThroughAndSendsIdentity(t *testing.T) {
	a := newFakeAgent(t)
	rc, out, _ := run(addEnv(), conf(a.sock, ""))
	if rc != 0 || out != prev {
		t.Fatalf("rc=%d out=%s", rc, out)
	}
	r := a.reqs[0]
	if r.Command != "ADD" || r.Namespace != "ns1" || r.Name != "p1" || r.UID != "uid-1" || r.ContainerID != "abc" ||
		strings.Join(r.IPs, ",") != "10.244.1.5,fd00:10:244:1::5" {
		t.Fatalf("request %+v", r)
	}
}

func TestAddAgentDown(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	rc, out, _ := run(addEnv(), conf(sock, ""))
	var e cniError
	_ = json.Unmarshal([]byte(out), &e)
	if rc != 1 || e.Code != codeTryAgainLater || e.CNIVersion != "1.0.0" || !strings.Contains(e.Msg, "must not start unprotected") {
		t.Fatalf("default Fail: rc=%d out=%s", rc, out)
	}
	rc, out, errs := run(addEnv(), conf(sock, `,"failurePolicy":"Ignore"`))
	if rc != 0 || out != prev || !strings.Contains(errs, "Ignore") {
		t.Fatalf("Ignore: rc=%d out=%s err=%s", rc, out, errs)
	}
}

func TestAddTimeout(t *testing.T) {
	a := newFakeAgent(t)
	a.delay = 2 * time.Second
	start := time.Now()
	rc, out, _ := run(addEnv(), conf(a.sock, `,"timeout":"300ms"`))
	if rc != 1 || !strings.Contains(out, `"code":11`) || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("rc=%d out=%s after %v", rc, out, time.Since(start))
	}
	rc, _, _ = run(addEnv(), conf(a.sock, `,"timeout":0.3,"failurePolicy":"Ignore"`))
	if rc != 0 {
		t.Fatal("numeric timeout + Ignore")
	}
}

func TestAddRefusedIsNotTransient(t *testing.T) {
	a := newFakeAgent(t)
	a.status = 404
	// a refusal (pod unknown) fails even with Ignore: the agent is up and said no
	rc, out, _ := run(addEnv(), conf(a.sock, `,"failurePolicy":"Ignore"`))
	if rc != 1 || !strings.Contains(out, `"code":100`) {
		t.Fatalf("rc=%d out=%s", rc, out)
	}
	a.status = 503
	if rc, out, _ := run(addEnv(), conf(a.sock, "")); rc != 1 || !strings.Contains(out, `"code":11`) {
		t.Fatalf("503 must be transient: %d %s", rc, out)
	}
}

func TestAddWithoutPrevResultOrK8sArgs(t *testing.T) {
	a := newFakeAgent(t)
	rc, out, _ := run(addEnv(), []byte(`{"cniVersion":"1.0.0","name":"n","type":"berth","socket":"`+a.sock+`"}`))
	if rc != 1 || !strings.Contains(out, "chained") {
		t.Fatalf("no prevResult: %d %s", rc, out)
	}
	env := addEnv()
	env.Args = ""
	if rc, out, _ := run(env, conf(a.sock, "")); rc != 0 || out != prev || len(a.reqs) != 0 {
		t.Fatalf("non-k8s sandbox must pass through: %d %s %v", rc, out, a.reqs)
	}
}

func TestDelNeverFails(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	env := addEnv()
	env.Command = "DEL"
	if rc, out, _ := run(env, conf(sock, "")); rc != 0 || out != "" {
		t.Fatalf("DEL with agent down: %d %q", rc, out)
	}
	a := newFakeAgent(t)
	a.status = 500
	if rc, _, _ := run(env, conf(a.sock, "")); rc != 0 || a.reqs[0].Command != "DEL" || a.reqs[0].ContainerID != "abc" {
		t.Fatalf("DEL %d %+v", rc, a.reqs)
	}
	// twice: idempotent from the plugin's side
	if rc, _, _ := run(env, conf(a.sock, "")); rc != 0 {
		t.Fatal("second DEL")
	}
}

func TestVersionAndIncompatible(t *testing.T) {
	rc, out, _ := run(Env{Command: "VERSION"}, []byte(`{"cniVersion":"0.3.1"}`))
	var v struct {
		CNIVersion        string   `json:"cniVersion"`
		SupportedVersions []string `json:"supportedVersions"`
	}
	_ = json.Unmarshal([]byte(out), &v)
	if rc != 0 || v.CNIVersion != "0.3.1" || strings.Join(v.SupportedVersions, ",") != "0.3.0,0.3.1,0.4.0,1.0.0,1.1.0" {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, out, _ := run(Env{Command: "VERSION"}, nil); rc != 0 || !strings.Contains(out, `"cniVersion":"1.1.0"`) {
		t.Fatalf("VERSION without stdin: %s", out)
	}
	rc, out, _ = run(addEnv(), []byte(`{"cniVersion":"0.2.0","name":"n","type":"berth","prevResult":{}}`))
	if rc != 1 || !strings.Contains(out, `"code":1,`) {
		t.Fatalf("0.2.0: %d %s", rc, out)
	}
	rc, out, _ = run(addEnv(), []byte(`{"cniVersion":"1.0.0","name":"n","type":"berth","failurePolicy":"Maybe","prevResult":{}}`))
	if rc != 1 || !strings.Contains(out, `"code":7`) {
		t.Fatalf("bad policy: %d %s", rc, out)
	}
}

func TestPrevResultFormats(t *testing.T) {
	// 0.3.1 / 0.4.0 / 1.x all carry ips[].address with a prefix length
	for _, pr := range []string{
		`{"cniVersion":"0.3.1","interfaces":[{"name":"eth0"}],"ips":[{"version":"4","address":"10.1.0.2/24","interface":0}]}`,
		`{"cniVersion":"1.1.0","ips":[{"address":"10.1.0.2/24"}]}`,
	} {
		ips, err := prevIPs(json.RawMessage(pr))
		if err != nil || len(ips) != 1 || ips[0] != "10.1.0.2" {
			t.Fatalf("%s: %v %v", pr, ips, err)
		}
	}
	// the result is passed through byte for byte in the configured version
	a := newFakeAgent(t)
	c := []byte(`{"cniVersion":"0.3.1","name":"k","type":"berth","socket":"` + a.sock + `","prevResult":{"cniVersion":"0.3.1","ips":[{"version":"4","address":"10.1.0.2/24"}],"routes":[{"dst":"0.0.0.0/0"}]}}`)
	rc, out, _ := run(addEnv(), c)
	if rc != 0 || out != `{"cniVersion":"0.3.1","ips":[{"version":"4","address":"10.1.0.2/24"}],"routes":[{"dst":"0.0.0.0/0"}]}` {
		t.Fatalf("%d %s", rc, out)
	}
}

func TestCheckGCStatus(t *testing.T) {
	a := newFakeAgent(t)
	env := addEnv()
	env.Command = "CHECK"
	if rc, _, _ := run(env, conf(a.sock, "")); rc != 0 || a.reqs[0].Command != "CHECK" || len(a.reqs[0].IPs) != 2 {
		t.Fatalf("CHECK %d %+v", rc, a.reqs)
	}
	a.status = 409
	if rc, _, _ := run(env, conf(a.sock, "")); rc != 1 {
		t.Fatal("CHECK must report a missing registration")
	}
	a.status = 200
	gc := []byte(`{"cniVersion":"1.1.0","name":"k","type":"berth","socket":"` + a.sock + `","cni.dev/valid-attachments":[{"containerID":"c1","ifname":"eth0"}]}`)
	if rc, _, _ := run(Env{Command: "GC"}, gc); rc != 0 {
		t.Fatal("GC")
	}
	last := a.reqs[len(a.reqs)-1]
	if last.Command != "GC" || len(last.ValidAttachments) != 1 || last.ValidAttachments[0].ContainerID != "c1" {
		t.Fatalf("GC request %+v", last)
	}
	if rc, out, _ := run(Env{Command: "STATUS"}, []byte(`{"cniVersion":"1.1.0","name":"k","type":"berth","socket":"/nonexistent"}`)); rc != 0 || out != "" {
		t.Fatalf("STATUS %d %s", rc, out)
	}
}

func TestMain(m *testing.M) { os.Exit(m.Run()) }
