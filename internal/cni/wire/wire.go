// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package wire is the protocol between the berth CNI plugin and the node
// agent: JSON over HTTP on a unix socket. Standard library only, so the
// plugin binary stays small.
package wire

// DefaultSocket is where the agent listens (hostPath /run/berth).
const DefaultSocket = "/run/berth/cni.sock"

// Path is the single endpoint (POST).
const Path = "/v1/cni"

// Attachment identifies one sandbox interface (CNI GC).
type Attachment struct {
	ContainerID string `json:"containerID"`
	IfName      string `json:"ifname,omitempty"`
}

// Request is one plugin invocation.
type Request struct {
	Command     string   `json:"command"` // ADD | DEL | CHECK | GC
	ContainerID string   `json:"containerID,omitempty"`
	IfName      string   `json:"ifName,omitempty"`
	Netns       string   `json:"netns,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
	Name        string   `json:"name,omitempty"`
	UID         string   `json:"uid,omitempty"`
	IPs         []string `json:"ips,omitempty"`
	// ValidAttachments (GC): every sandbox the runtime still has.
	ValidAttachments []Attachment `json:"validAttachments,omitempty"`
}

// EgressStatus describes one selecting egress / family after an ADD.
type EgressStatus struct {
	Egress        string `json:"egress"`
	Family        int    `json:"family"`
	ActiveBlocks  int    `json:"activeBlocks"`
	OnUnavailable string `json:"onUnavailable"`
}

// Response is the agent's answer. HTTP status 200 means success; anything
// else carries Message as the error.
type Response struct {
	Selected bool           `json:"selected"`
	Message  string         `json:"message,omitempty"`
	Egresses []EgressStatus `json:"egresses,omitempty"`
	// Waited is how long the agent waited for its dataplane (ADD), in ms.
	WaitedMs int64 `json:"waitedMs,omitempty"`
}
