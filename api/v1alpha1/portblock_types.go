// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Family is an IP family.
// +kubebuilder:validation:Enum=IPv4;IPv6
type Family string

const (
	FamilyIPv4 Family = "IPv4"
	FamilyIPv6 Family = "IPv6"
)

// BlockState is the lifecycle state of a PortBlock.
// +kubebuilder:validation:Enum=Active;Draining
type BlockState string

const (
	// BlockActive blocks are used for new connections.
	BlockActive BlockState = "Active"
	// BlockDraining blocks accept replies for existing flows only.
	BlockDraining BlockState = "Draining"
)

// Labels set on PortBlocks for convenient listing.
const (
	LabelEgressNAT = "egress.berth.dev/egressnat"
	LabelNode      = "egress.berth.dev/node"
)

// PortBlockSpec describes one claimed block. It is immutable.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
// +kubebuilder:validation:XValidation:rule="self.start <= self.end",message="start must be <= end"
type PortBlockSpec struct {
	// EgressNAT is the name of the owning EgressNAT.
	// +kubebuilder:validation:MinLength=1
	EgressNAT string `json:"egressNAT"`
	Family    Family `json:"family"`
	// EgressIP is the egress address this block belongs to.
	EgressIP string `json:"egressIP"`
	// Start is the first port (inclusive).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=65535
	Start int32 `json:"start"`
	// End is the last port (inclusive).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=65535
	End int32 `json:"end"`
	// NodeName is the node owning the block.
	// +kubebuilder:validation:MinLength=1
	NodeName string `json:"nodeName"`
	// NodeSID is the SRv6 SID of the owning node (IPv6 address).
	// +kubebuilder:validation:MaxLength=45
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6",message="must be an IPv6 address"
	NodeSID string `json:"nodeSID"`
	// NodeAddress is the node's IPv6 InternalIP.
	// +kubebuilder:validation:MaxLength=45
	// +kubebuilder:validation:XValidation:rule="isIP(self) && ip(self).family() == 6",message="must be an IPv6 address"
	NodeAddress string `json:"nodeAddress"`
}

// PortBlockStatus is the mutable state of a PortBlock.
type PortBlockStatus struct {
	// +kubebuilder:default=Active
	State BlockState `json:"state,omitempty"`
	// DrainingSince is when the block entered Draining.
	// +optional
	DrainingSince *metav1.Time `json:"drainingSince,omitempty"`
}

// PortBlock is one claimed block of ports (also ICMP echo ids) for an EgressNAT.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=pb
// +kubebuilder:printcolumn:name="EgressNAT",type=string,JSONPath=`.spec.egressNAT`
// +kubebuilder:printcolumn:name="Family",type=string,JSONPath=`.spec.family`
// +kubebuilder:printcolumn:name="Start",type=integer,JSONPath=`.spec.start`
// +kubebuilder:printcolumn:name="End",type=integer,JSONPath=`.spec.end`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.spec.nodeName`
// +kubebuilder:printcolumn:name="State",type=string,JSONPath=`.status.state`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type PortBlock struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PortBlockSpec   `json:"spec"`
	Status PortBlockStatus `json:"status,omitempty"`
}

// PortBlockList contains a list of PortBlock.
// +kubebuilder:object:root=true
type PortBlockList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PortBlock `json:"items"`
}

func init() {
	SchemeBuilder.Register(&PortBlock{}, &PortBlockList{})
}
