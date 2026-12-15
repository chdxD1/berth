// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package cniplugin implements the berth CNI chain plugin (binary
// cmd/berth-cni, installed as "berth" in the CNI bin directory). It is
// placed after the main CNI in a conflist. On ADD it hands the pod's identity
// and addresses (from prevResult) to the node agent over a unix socket and
// waits until the agent has installed the nft rules that decide the pod's
// egress traffic; only then does the sandbox (and the pod) start. prevResult
// is passed through unchanged. See docs/cni-chaining.md.
package cniplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chdxD1/berth/internal/cni/wire"
)

// SupportedVersions are the CNI spec versions this plugin implements.
var SupportedVersions = []string{"0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0"}

// Failure policies.
const (
	FailurePolicyFail   = "Fail"
	FailurePolicyIgnore = "Ignore"
)

// DefaultTimeout bounds the wait for the agent.
const DefaultTimeout = 10 * time.Second

// CNI error codes used (spec: 11 = try again later; 100+ = plugin specific).
const (
	codeIncompatibleVersion = 1
	codeInvalidConfig       = 7
	codeTryAgainLater       = 11
	codeAgentRefused        = 100
)

// Config is the plugin's network configuration (its entry in the conflist,
// with the runtime-injected fields).
type Config struct {
	CNIVersion    string          `json:"cniVersion"`
	Name          string          `json:"name"`
	Type          string          `json:"type"`
	Socket        string          `json:"socket,omitempty"`
	Timeout       json.RawMessage `json:"timeout,omitempty"` // "10s" or seconds
	FailurePolicy string          `json:"failurePolicy,omitempty"`
	PrevResult    json.RawMessage `json:"prevResult,omitempty"`
	// GC (CNI 1.1)
	ValidAttachments []wire.Attachment `json:"cni.dev/valid-attachments,omitempty"`
}

func (c *Config) timeout() (time.Duration, error) {
	raw := strings.TrimSpace(string(c.Timeout))
	if raw == "" || raw == "null" {
		return DefaultTimeout, nil
	}
	if strings.HasPrefix(raw, `"`) {
		var s string
		if err := json.Unmarshal(c.Timeout, &s); err != nil {
			return 0, err
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			if n, err2 := strconv.ParseFloat(s, 64); err2 == nil {
				return time.Duration(n * float64(time.Second)), nil
			}
			return 0, err
		}
		return d, nil
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(n * float64(time.Second)), nil
}

// Env is the CNI environment of one invocation.
type Env struct {
	Command, ContainerID, Netns, IfName, Args, Path string
}

// EnvFrom reads the CNI_* variables.
func EnvFrom(getenv func(string) string) Env {
	return Env{Command: getenv("CNI_COMMAND"), ContainerID: getenv("CNI_CONTAINERID"), Netns: getenv("CNI_NETNS"),
		IfName: getenv("CNI_IFNAME"), Args: getenv("CNI_ARGS"), Path: getenv("CNI_PATH")}
}

// cniError is the spec's error result.
type cniError struct {
	CNIVersion string `json:"cniVersion"`
	Code       int    `json:"code"`
	Msg        string `json:"msg"`
	Details    string `json:"details,omitempty"`
}

// Dialer opens the agent connection (tests replace it).
type Dialer func(ctx context.Context, socket string) (net.Conn, error)

func unixDialer(ctx context.Context, socket string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socket)
}

// Plugin runs one invocation.
type Plugin struct {
	Stdout, Stderr io.Writer
	Dial           Dialer
}

// Run executes the command and returns the process exit code.
func (p *Plugin) Run(env Env, stdin []byte) int {
	if p.Dial == nil {
		p.Dial = unixDialer
	}
	var conf Config
	if env.Command != "VERSION" || len(bytes.TrimSpace(stdin)) > 0 {
		if err := json.Unmarshal(stdin, &conf); err != nil {
			return p.fail(conf.CNIVersion, codeInvalidConfig, "invalid network configuration", err.Error())
		}
	}
	if env.Command == "VERSION" {
		v := conf.CNIVersion
		if v == "" {
			v = SupportedVersions[len(SupportedVersions)-1]
		}
		return p.out(map[string]any{"cniVersion": v, "supportedVersions": SupportedVersions})
	}
	if !supported(conf.CNIVersion) {
		return p.fail(conf.CNIVersion, codeIncompatibleVersion, "incompatible CNI version",
			fmt.Sprintf("berth supports %s, got %q", strings.Join(SupportedVersions, ", "), conf.CNIVersion))
	}
	timeout, err := conf.timeout()
	if err != nil || timeout <= 0 {
		return p.fail(conf.CNIVersion, codeInvalidConfig, "invalid timeout", fmt.Sprint(string(conf.Timeout), err))
	}
	policy := conf.FailurePolicy
	if policy == "" {
		policy = FailurePolicyFail
	}
	if policy != FailurePolicyFail && policy != FailurePolicyIgnore {
		return p.fail(conf.CNIVersion, codeInvalidConfig, "invalid failurePolicy", policy+" (want Fail or Ignore)")
	}
	socket := conf.Socket
	if socket == "" {
		socket = wire.DefaultSocket
	}
	k8s := parseArgs(env.Args)
	req := wire.Request{Command: env.Command, ContainerID: env.ContainerID, IfName: env.IfName, Netns: env.Netns,
		Namespace: k8s["K8S_POD_NAMESPACE"], Name: k8s["K8S_POD_NAME"], UID: k8s["K8S_POD_UID"]}

	switch env.Command {
	case "ADD":
		if len(conf.PrevResult) == 0 {
			return p.fail(conf.CNIVersion, codeInvalidConfig, "berth must be chained after the main CNI plugin (no prevResult)", "")
		}
		ips, err := prevIPs(conf.PrevResult)
		if err != nil {
			return p.fail(conf.CNIVersion, codeInvalidConfig, "cannot parse prevResult", err.Error())
		}
		req.IPs = ips
		if req.Namespace == "" || req.Name == "" {
			// not a Kubernetes pod (no K8S_POD_* args): nothing to decide
			p.logf("ADD %s: no K8S_POD_NAMESPACE/K8S_POD_NAME, passing through", env.ContainerID)
			return p.passThrough(conf)
		}
		if _, err := p.call(socket, timeout, req); err != nil {
			if policy == FailurePolicyIgnore && transient(err) {
				p.logf("ADD %s/%s: %v (failurePolicy Ignore: continuing without berth)", req.Namespace, req.Name, err)
				return p.passThrough(conf)
			}
			return p.callFailed(conf.CNIVersion, err)
		}
		return p.passThrough(conf)
	case "DEL":
		// never fail a teardown: errors are logged only
		if _, err := p.call(socket, timeout, req); err != nil {
			p.logf("DEL %s %s/%s: %v (ignored)", env.ContainerID, req.Namespace, req.Name, err)
		}
		return 0
	case "CHECK":
		if req.Namespace == "" || req.Name == "" {
			return 0
		}
		ips, err := prevIPs(conf.PrevResult)
		if err == nil {
			req.IPs = ips
		}
		if _, err := p.call(socket, timeout, req); err != nil {
			if policy == FailurePolicyIgnore && transient(err) {
				return 0
			}
			return p.callFailed(conf.CNIVersion, err)
		}
		return 0
	case "GC":
		req.ValidAttachments = conf.ValidAttachments
		if req.ValidAttachments == nil {
			req.ValidAttachments = []wire.Attachment{}
		}
		if _, err := p.call(socket, timeout, req); err != nil {
			p.logf("GC: %v (ignored)", err)
		}
		return 0
	case "STATUS":
		// Always ready: a failing STATUS makes the runtime report the whole
		// node's network as not ready. Pod starts are gated per pod (ADD).
		return 0
	}
	return p.fail(conf.CNIVersion, 4, "unknown CNI_COMMAND", env.Command)
}

func supported(v string) bool {
	for _, s := range SupportedVersions {
		if s == v {
			return true
		}
	}
	return false
}

// parseArgs parses CNI_ARGS ("K=V;K2=V2").
func parseArgs(s string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Split(s, ";") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

// prevIPs extracts the addresses of prevResult (0.3.x .. 1.1.0 all use
// "ips": [{"address": "10.0.0.5/24", ...}]).
func prevIPs(raw json.RawMessage) ([]string, error) {
	var r struct {
		IPs []struct {
			Address string `json:"address"`
		} `json:"ips"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	var out []string
	for _, ip := range r.IPs {
		a := ip.Address
		if i := strings.IndexByte(a, '/'); i >= 0 {
			a = a[:i]
		}
		if a != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

// passThrough prints prevResult unchanged (or an empty result).
func (p *Plugin) passThrough(conf Config) int {
	if len(conf.PrevResult) > 0 {
		_, _ = p.Stdout.Write(conf.PrevResult)
		return 0
	}
	return p.out(map[string]any{"cniVersion": conf.CNIVersion})
}

func (p *Plugin) out(v any) int {
	b, _ := json.Marshal(v)
	_, _ = p.Stdout.Write(b)
	return 0
}

func (p *Plugin) fail(version string, code int, msg, details string) int {
	if version == "" {
		version = SupportedVersions[len(SupportedVersions)-1]
	}
	b, _ := json.Marshal(cniError{CNIVersion: version, Code: code, Msg: "berth: " + msg, Details: details})
	_, _ = p.Stdout.Write(b)
	return 1
}

func (p *Plugin) logf(format string, args ...any) {
	if p.Stderr != nil {
		fmt.Fprintf(p.Stderr, "berth: "+format+"\n", args...)
	}
}

// errTransient: the agent could not be reached or did not answer in time.
type errTransient struct{ error }

func transient(err error) bool {
	var t errTransient
	return errors.As(err, &t)
}

func (p *Plugin) callFailed(version string, err error) int {
	if transient(err) {
		return p.fail(version, codeTryAgainLater, "node agent unavailable (failurePolicy Fail: the pod must not start unprotected)", err.Error())
	}
	return p.fail(version, codeAgentRefused, "node agent refused the request", err.Error())
}

func (p *Plugin) call(socket string, timeout time.Duration, req wire.Request) (wire.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	body, _ := json.Marshal(req)
	c := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return p.Dial(ctx, socket) },
	}}
	hr, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://berth"+wire.Path, bytes.NewReader(body))
	hr.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(hr)
	if err != nil {
		return wire.Response{}, errTransient{err}
	}
	defer resp.Body.Close()
	var out wire.Response
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = json.Unmarshal(b, &out)
	switch {
	case resp.StatusCode == http.StatusOK:
		return out, nil
	case resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
		return out, errTransient{fmt.Errorf("agent: %s", out.Message)}
	default:
		return out, fmt.Errorf("agent: HTTP %d: %s", resp.StatusCode, out.Message)
	}
}
