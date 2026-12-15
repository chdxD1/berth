// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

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
	// ConditionLoadBalancerAssigned (announce mode Service) reports whether
	// the load-balancer implementation assigned every egress IP to the
	// EgressNAT's Service. Return traffic is steered only for assigned IPs.
	ConditionLoadBalancerAssigned = "LoadBalancerAssigned"
)

// AnnotationSteering is set by the berth agent on its own pod: the
// comma-separated names of the EgressNATs in announce mode Service this node
// is eligible for and has synced its dataplane for (steering installed for
// every assigned egress IP). The controller marks a node's endpoint of an
// EgressNAT's Service ready only when the EgressNAT is listed.
const AnnotationSteering = "egress.berth.dev/steering"

// AnnounceMode is how the egress IPs are attracted to the cluster.
// +kubebuilder:validation:Enum=Builtin;Service
type AnnounceMode string

const (
	// AnnounceBuiltin: the nodes of gatewayNodeSelector elect one gateway per
	// EgressNAT (Lease), which answers ARP / neighbour discovery for the
	// egress IPs (proxy entries, gratuitous ARP / unsolicited NA on takeover)
	// and steers all return traffic.
	AnnounceBuiltin AnnounceMode = "Builtin"
	// AnnounceService: the controller publishes a Service of type
	// LoadBalancer requesting the egress IPs, with every node of
	// gatewayNodeSelector as an endpoint; a load-balancer implementation
	// (MetalLB, kube-vip, ...) announces them. Every eligible node steers,
	// berth announces nothing itself. See docs/announcement.md.
	AnnounceService AnnounceMode = "Service"
)

// Announce selects how the egress IPs are attracted.
type Announce struct {
	// Mode is Builtin (default) or Service.
	// +kubebuilder:default=Builtin
	// +optional
	Mode AnnounceMode `json:"mode,omitempty"`
	// Service configures the LoadBalancer Service of mode Service.
	// +optional
	Service *ServiceAnnounce `json:"service,omitempty"`
}

// ServiceAnnounce is passed through to the generated Service.
type ServiceAnnounce struct {
	// LoadBalancerClass of the Service (selects the implementation; changing
	// it re-creates the Service).
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
	// Annotations added to the Service. The controller requests the egress
	// IPs with the annotations of the implementations it knows
	// (metallb.io/loadBalancerIPs, kube-vip.io/loadbalancerIPs,
	// lbipam.cilium.io/ips); an entry here with the same key wins.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// Labels added to the Service (e.g. for an implementation's service selectors).
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// ExternalTrafficPolicy of the Service. Local (default) makes the
	// implementation announce only from nodes with an endpoint, i.e. the
	// nodes of gatewayNodeSelector. With Cluster node selection is left to
	// the implementation's own configuration.
	// +kubebuilder:default=Local
	// +kubebuilder:validation:Enum=Local;Cluster
	// +optional
	ExternalTrafficPolicy string `json:"externalTrafficPolicy,omitempty"`
	// IPFamilyPolicy of the Service; default RequireDualStack with two
	// egress IPs, SingleStack with one.
	// +kubebuilder:validation:Enum=SingleStack;PreferDualStack;RequireDualStack
	// +optional
	IPFamilyPolicy string `json:"ipFamilyPolicy,omitempty"`
}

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

	// GatewayNodeSelector restricts which nodes may act as the gateway
	// (Builtin) or attract and steer return traffic (Service).
	// +optional
	GatewayNodeSelector map[string]string `json:"gatewayNodeSelector,omitempty"`

	// Announce selects how the egress IPs are attracted: Builtin (one
	// elected gateway, default) or Service (a LoadBalancer Service handled
	// by MetalLB, kube-vip, ...; every eligible node steers).
	// +optional
	Announce *Announce `json:"announce,omitempty"`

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

// LoadBalancerStatus is what the load-balancer implementation reported.
type LoadBalancerStatus struct {
	// Service is the generated Service (namespace/name).
	Service string `json:"service"`
	// IngressIPs are the addresses in the Service's status.loadBalancer.ingress.
	// Return traffic is steered only for egress IPs listed here.
	// +optional
	// +listType=set
	IngressIPs []string `json:"ingressIPs,omitempty"`
}

// EgressNATStatus defines the observed state of EgressNAT.
type EgressNATStatus struct {
	// GatewayNode is the node currently holding the gateway lease (Builtin).
	// +optional
	GatewayNode string `json:"gatewayNode,omitempty"`
	// SteeringNodes are the nodes that receive and steer return traffic:
	// the gateway (Builtin), or the ready endpoints of the Service (Service).
	// +optional
	// +listType=set
	SteeringNodes []string `json:"steeringNodes,omitempty"`
	// LoadBalancer is the state of the Service (announce mode Service).
	// +optional
	LoadBalancer *LoadBalancerStatus `json:"loadBalancer,omitempty"`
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
// +kubebuilder:printcolumn:name="Announce",type=string,JSONPath=`.spec.announce.mode`
// +kubebuilder:printcolumn:name="Gateway",type=string,JSONPath=`.status.gatewayNode`
// +kubebuilder:printcolumn:name="Steering",type=string,JSONPath=`.status.steeringNodes`,priority=1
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
