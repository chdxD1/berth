// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"net/netip"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// Noop is a Dataplane that only logs what it would do. It reports zero usage.
// Selected with --dataplane=fake.
type Noop struct{}

// NewNoop returns a logging no-op dataplane.
func NewNoop() *Noop { return &Noop{} }

func (*Noop) Apply(ctx context.Context, s State) error {
	n := Normalize(s)
	log.FromContext(ctx).WithName("dataplane").Info("apply (noop)", "node", n.NodeName, "egresses", len(n.Egresses), "state", n)
	return nil
}

func (*Noop) Usage(context.Context, netip.Addr, PortRange) (int, error) { return 0, nil }

func (*Noop) Cleanup(ctx context.Context) error {
	log.FromContext(ctx).WithName("dataplane").Info("cleanup (noop)")
	return nil
}
