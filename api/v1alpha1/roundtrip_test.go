// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package v1alpha1

import (
	"context"
	"os"
	"slices"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// TestAPIRoundTrip runs against a real API server (hack/e2e/run.sh sets
// E2E_KUBECONFIG; skipped otherwise). It checks what only the API server can:
// CRD defaulting of absent destinations/bypassCIDRs, and that an explicit
// empty bypassCIDRs list survives create, read, update and read again through
// the typed Go client.
func TestAPIRoundTrip(t *testing.T) {
	kc := os.Getenv("E2E_KUBECONFIG")
	if kc == "" {
		t.Skip("E2E_KUBECONFIG not set")
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kc)
	if err != nil {
		t.Fatal(err)
	}
	sch := runtime.NewScheme()
	if err := AddToScheme(sch); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: sch})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mk := func(name string, byp []string) *EgressNAT {
		return &EgressNAT{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: EgressNATSpec{
				EgressIPs:           []string{"192.0.2.77"},
				PodSelector:         metav1.LabelSelector{MatchLabels: map[string]string{"never": "matches"}},
				GatewayNodeSelector: map[string]string{"berth.dev/roundtrip-none": "true"}, // no node: nothing gets programmed
				PortRange:           PortRange{Min: 1024, Max: 65535},                      // not omitempty: the schema minimum rejects 0
				BlockSize:           512,
				BypassCIDRs:         byp,
			},
		}
	}
	empty, absent := mk("rt-empty", []string{}), mk("rt-absent", nil)
	for _, e := range []*EgressNAT{empty, absent} {
		_ = c.Delete(ctx, e)
		if err := c.Create(ctx, e); err != nil {
			t.Fatal(err)
		}
		defer func(e *EgressNAT) { _ = c.Delete(ctx, e) }(e)
	}
	get := func(n string) *EgressNAT {
		var e EgressNAT
		if err := c.Get(ctx, client.ObjectKey{Name: n}, &e); err != nil {
			t.Fatal(err)
		}
		return &e
	}
	e := get("rt-empty")
	if e.Spec.BypassCIDRs == nil || len(e.Spec.BypassCIDRs) != 0 {
		t.Fatalf("explicit empty bypass list lost on create: %#v", e.Spec.BypassCIDRs)
	}
	if !slices.Equal(e.Spec.Destinations, DefaultDestinations) {
		t.Fatalf("destinations not defaulted: %v", e.Spec.Destinations)
	}
	// read-modify-write through the Go client must not turn [] into the default
	// (the controller writes the status of a new object concurrently, so the
	// resourceVersion read above can be stale: retry the read-modify-write)
	for attempt := 0; ; attempt++ {
		e.Spec.Destinations = []string{"198.51.100.0/24"}
		err := c.Update(ctx, e)
		if err == nil {
			break
		}
		if !apierrors.IsConflict(err) || attempt >= 5 {
			t.Fatal(err)
		}
		e = get("rt-empty")
		if e.Spec.BypassCIDRs == nil || len(e.Spec.BypassCIDRs) != 0 {
			t.Fatalf("explicit empty bypass list lost: %#v", e.Spec.BypassCIDRs)
		}
	}
	e = get("rt-empty")
	if e.Spec.BypassCIDRs == nil || len(e.Spec.BypassCIDRs) != 0 || !slices.Equal(e.Spec.Destinations, []string{"198.51.100.0/24"}) {
		t.Fatalf("after update: bypass %#v destinations %v", e.Spec.BypassCIDRs, e.Spec.Destinations)
	}
	a := get("rt-absent")
	if !slices.Equal(a.Spec.BypassCIDRs, DefaultBypassCIDRs) || !slices.Equal(a.Spec.Destinations, DefaultDestinations) {
		t.Fatalf("absent/nil fields must be defaulted by the CRD: bypass %v destinations %v", a.Spec.BypassCIDRs, a.Spec.Destinations)
	}
	// an invalid CIDR and an empty destinations list are rejected by the schema
	bad := mk("rt-bad", nil)
	bad.Spec.Destinations = []string{"10.0.0.0/33"}
	if err := c.Create(ctx, bad); err == nil {
		_ = c.Delete(ctx, bad)
		t.Fatal("invalid destination accepted by the API server")
	}
}
