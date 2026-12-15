// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build !linux

package dataplane

import (
	"context"
	"net/netip"
)

type nopAnnouncer struct{}

// NewAnnouncer returns a no-op announcer on non-Linux systems.
func NewAnnouncer() Announcer { return nopAnnouncer{} }

func (nopAnnouncer) Announce(context.Context, string, netip.Addr) {}
