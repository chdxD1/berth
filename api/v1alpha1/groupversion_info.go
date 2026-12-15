// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

// Package v1alpha1 contains the egress.berth.dev/v1alpha1 API types.
// +kubebuilder:object:generate=true
// +groupName=egress.berth.dev
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

var (
	// GroupVersion is the group/version used to register these objects.
	GroupVersion = schema.GroupVersion{Group: "egress.berth.dev", Version: "v1alpha1"}

	// SchemeBuilder adds the types to a scheme.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

	// AddToScheme registers the types.
	AddToScheme = SchemeBuilder.AddToScheme
)
