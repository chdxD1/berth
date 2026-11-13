package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Defaults for the port range and block size.
const (
	DefaultPortMin   int32 = 1024
	DefaultPortMax   int32 = 65535
	DefaultBlockSize int32 = 512
)

// Condition types set on EgressNAT.
const (
	// ConditionValid reports whether the spec passed semantic validation.
	ConditionValid = "Valid"
	// ConditionGatewayElected reports whether a gateway node holds the lease.
	ConditionGatewayElected = "GatewayElected"
	// ConditionPortsExhausted is set by agents when a node cannot claim more blocks.
	ConditionPortsExhausted = "PortsExhausted"
	// ConditionDestinationOverlap is set (informational, never blocking) when
	// another EgressNAT lists an identical destination prefix of the same
	// family. If both select the same pod, the smallest EgressNAT name wins.
	ConditionDestinationOverlap = "DestinationOverlap"
)

// OnUnavailable is what a node does with traffic of a selected pod to a
// destination of this egress while it has no active port block for the
// egress (none claimed yet, range exhausted, API unreachable). See
// docs/leak-protection.md.
// +kubebuilder:validation:Enum=Drop;Hold;Allow
type OnUnavailable string

const (
	// OnUnavailableDrop drops such packets on the node (fail closed).
	OnUnavailableDrop OnUnavailable = "Drop"
	// OnUnavailableHold queues new flows to the node agent, which claims a
	// block immediately and then releases them (SNATed); packets still held
	// after the hold timeout are dropped.
	OnUnavailableHold OnUnavailable = "Hold"
	// OnUnavailableAllow lets such packets fall through to the CNI (typically
	// masqueraded to the node IP): the behaviour before this field existed.
	OnUnavailableAllow OnUnavailable = "Allow"
)

// PortRange is an inclusive range of L4 ports / ICMP echo ids.
type PortRange struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=1024
	Min int32 `json:"min"`
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=65535
	Max int32 `json:"max"`
}

// EgressNATSpec defines the desired state of EgressNAT.
// +kubebuilder:validation:XValidation:rule="self.portRange.min <= self.portRange.max",message="portRange.min must be <= portRange.max"
type EgressNATSpec struct {
	// EgressIPs are the shared egress addresses: at least one, at most one per family.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +listType=set
	// +kubebuilder:validation:items:MaxLength=45
	// +kubebuilder:validation:items:XValidation:rule="isIP(self)",message="must be an IP address"
	EgressIPs []string `json:"egressIPs"`

	// NamespaceSelector selects namespaces whose pods may be NATed; nil selects all.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// PodSelector selects the pods to NAT.
	PodSelector metav1.LabelSelector `json:"podSelector"`

	// GatewayNodeSelector restricts which nodes may act as the gateway.
	// +optional
	GatewayNodeSelector map[string]string `json:"gatewayNodeSelector,omitempty"`

	// PortRange is the range of ports handed out in blocks.
	// +kubebuilder:default={min:1024,max:65535}
	PortRange PortRange `json:"portRange,omitempty"`

	// BlockSize is the number of ports per block; a power of two in [64,4096].
	// +kubebuilder:default=512
	// +kubebuilder:validation:Minimum=64
	// +kubebuilder:validation:Maximum=4096
	// +kubebuilder:validation:XValidation:rule="self in [64, 128, 256, 512, 1024, 2048, 4096]",message="blockSize must be a power of two in [64,4096]"
	BlockSize int32 `json:"blockSize,omitempty"`

	// Destinations are the CIDRs (IPv4 and IPv6 mixed) this egress applies to.
	// Only prefixes of a family for which the egress has an egress IP are used.
	// Traffic to a destination covered by one of them (and not by a more
	// specific bypassCIDRs entry) is NATed with the egress IP.
	// +kubebuilder:default={"0.0.0.0/0","::/0"}
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MaxLength=49
	// +kubebuilder:validation:items:XValidation:rule="isCIDR(self)",message="must be a CIDR"
	// +optional
	Destinations []string `json:"destinations,omitempty"`

	// BypassCIDRs are routed normally (not NATed by this egress) unless a more
	// specific entry of destinations covers them: with the default list a
	// destination of 0.0.0.0/0 does not NAT private address space, but an
	// explicit 10.1.0.0/24 destination does. An explicit empty list disables
	// the fallback (the field is therefore not omitted when empty). Defaults to
	// the RFC1918, link-local, ULA and IPv6 link-local ranges.
	// +kubebuilder:default={"10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","fc00::/7","fe80::/10"}
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MaxLength=49
	// +kubebuilder:validation:items:XValidation:rule="isCIDR(self)",message="must be a CIDR"
	// +optional
	BypassCIDRs []string `json:"bypassCIDRs"`

	// ExcludedCIDRs are destinations that are never NATed (cluster, pod and service CIDRs).
	// This is a hard exclusion: it always wins over destinations.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=49
	// +kubebuilder:validation:items:XValidation:rule="isCIDR(self)",message="must be a CIDR"
	ExcludedCIDRs []string `json:"excludedCIDRs,omitempty"`

	// OnUnavailable decides what happens to traffic of a selected pod to a
	// destination of this egress while the pod's node has no active port block
	// for it: Drop (default, fail closed), Hold (queue new flows to the agent
	// until a block is claimed, drop after the hold timeout) or Allow (fall
	// through to the CNI, typically masquerade to the node IP).
	// +kubebuilder:default=Drop
	// +optional
	OnUnavailable OnUnavailable `json:"onUnavailable,omitempty"`
}

// BlockCount summarizes block usage for one family.
type BlockCount struct {
	Allocated int32 `json:"allocated"`
	Total     int32 `json:"total"`
}

// BlockStatus holds per-family block counts.
type BlockStatus struct {
	// +optional
	IPv4 *BlockCount `json:"ipv4,omitempty"`
	// +optional
	IPv6 *BlockCount `json:"ipv6,omitempty"`
}

// EgressNATStatus defines the observed state of EgressNAT.
type EgressNATStatus struct {
	// GatewayNode is the node currently holding the gateway lease.
	// +optional
	GatewayNode string `json:"gatewayNode,omitempty"`
	// +optional
	Blocks BlockStatus `json:"blocks,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EgressNAT selects pods that egress with a shared IP using distributed SNAT.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=enat
// +kubebuilder:printcolumn:name="EgressIPs",type=string,JSONPath=`.spec.egressIPs`
// +kubebuilder:printcolumn:name="Gateway",type=string,JSONPath=`.status.gatewayNode`
// +kubebuilder:printcolumn:name="V4 Blocks",type=integer,JSONPath=`.status.blocks.ipv4.allocated`
// +kubebuilder:printcolumn:name="V6 Blocks",type=integer,JSONPath=`.status.blocks.ipv6.allocated`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type EgressNAT struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   EgressNATSpec   `json:"spec"`
	Status EgressNATStatus `json:"status,omitempty"`
}

// EgressNATList contains a list of EgressNAT.
// +kubebuilder:object:root=true
type EgressNATList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EgressNAT `json:"items"`
}

func init() {
	SchemeBuilder.Register(&EgressNAT{}, &EgressNATList{})
}
