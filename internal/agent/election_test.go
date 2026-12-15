// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"testing"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func holder(t *testing.T, c client.Client, name string) string {
	t.Helper()
	var l coordv1.Lease
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: name}, &l); err != nil {
		t.Fatal(err)
	}
	if l.Spec.HolderIdentity == nil {
		return ""
	}
	return *l.Spec.HolderIdentity
}

func TestTryAcquireOrRenew(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	d := 15 * time.Second
	step := func(id string, at time.Time) bool {
		t.Helper()
		ok, err := TryAcquireOrRenew(ctx, c, "ns", "l", id, d, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !step("a", t0) || holder(t, c, "l") != "a" {
		t.Fatal("a should create and hold")
	}
	if step("b", t0.Add(5*time.Second)) {
		t.Fatal("b must not steal a live lease")
	}
	if !step("a", t0.Add(10*time.Second)) {
		t.Fatal("a renews")
	}
	if step("b", t0.Add(20*time.Second)) { // a renewed at +10s, expires at +25s
		t.Fatal("b must not steal before expiry")
	}
	if !step("b", t0.Add(26*time.Second)) || holder(t, c, "l") != "b" {
		t.Fatal("b takes over after expiry")
	}
	var l coordv1.Lease
	_ = c.Get(ctx, client.ObjectKey{Namespace: "ns", Name: "l"}, &l)
	if *l.Spec.LeaseTransitions != 1 {
		t.Fatalf("transitions=%d", *l.Spec.LeaseTransitions)
	}
	if step("a", t0.Add(27*time.Second)) {
		t.Fatal("a lost")
	}
	// Release lets another node acquire immediately.
	if err := ReleaseLease(ctx, c, "ns", "l", "a"); err != nil || holder(t, c, "l") != "b" {
		t.Fatal("release by non-holder must be a no-op")
	}
	if err := ReleaseLease(ctx, c, "ns", "l", "b"); err != nil {
		t.Fatal(err)
	}
	if !step("a", t0.Add(28*time.Second)) {
		t.Fatal("a acquires released lease")
	}
}

func TestLeaseElectorLifecycle(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	changes := make(chan struct{}, 10)
	mk := func(id string) *LeaseElector {
		return &LeaseElector{Client: c, Namespace: "ns", Identity: id, RenewPeriod: 10 * time.Millisecond,
			LeaseDuration: 15 * time.Second, RenewDeadline: time.Second, OnChange: func() { changes <- struct{}{} }}
	}
	a, b := mk("a"), mk("b")
	defer a.Stop()
	defer b.Stop()
	a.Sync(ctx, []string{"web"})
	waitFor(t, func() bool { return a.IsLeader("web") })
	b.Sync(ctx, []string{"web"})
	time.Sleep(60 * time.Millisecond)
	if b.IsLeader("web") || holder(t, c, LeasePrefix+"web") != "a" {
		t.Fatal("only one leader")
	}
	// a stops wanting web: releases; b takes over.
	a.Sync(ctx, nil)
	if a.IsLeader("web") {
		t.Fatal("a still leader")
	}
	waitFor(t, func() bool { return b.IsLeader("web") })
	if len(changes) == 0 {
		t.Fatal("OnChange never called")
	}
}

// A restarted agent that still holds the lease must be leader as soon as Sync
// returns (no reconcile may run with IsLeader=false and drop the gateway role).
func TestLeaseElectorRestartKeepsLeaseSynchronously(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().WithScheme(scheme(t)).Build()
	if ok, err := TryAcquireOrRenew(ctx, c, "ns", LeasePrefix+"web", "a", 15*time.Second, time.Now()); err != nil || !ok {
		t.Fatal("setup: a holds the lease", err)
	}
	// new process of "a", long renew period: only the synchronous first step can make it leader
	a := &LeaseElector{Client: c, Namespace: "ns", Identity: "a", RenewPeriod: time.Hour}
	defer a.Stop()
	a.Sync(ctx, []string{"web"})
	if !a.IsLeader("web") {
		t.Fatal("restarted holder must be leader right after Sync")
	}
	b := &LeaseElector{Client: c, Namespace: "ns", Identity: "b", RenewPeriod: time.Hour}
	defer b.Stop()
	b.Sync(ctx, []string{"web"})
	if b.IsLeader("web") || holder(t, c, LeasePrefix+"web") != "a" {
		t.Fatal("b must not take a live lease")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}
