// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build !linux

package divert

import (
	"context"
	"errors"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/chdxD1/berth/internal/dataplane"
)

// DefaultPinRoot is where the program, its maps and the tcx links are pinned.
const DefaultPinRoot = "/sys/fs/bpf/berth"

var errNotLinux = errors.New("the BPF divert needs Linux")

// Config configures the divert.
type Config struct {
	PinRoot    string
	Devices    []string
	Helper     string
	Mark       uint32
	ReturnMark uint32
	AheadOf    []string
	Registerer prometheus.Registerer
}

// DefaultAheadOf matches the tcx programs of Cilium and Calico.
var DefaultAheadOf = []string{"cil_*", "cali_*"}

// Divert is not available on this platform.
type Divert struct{}

// Supported reports that the divert needs Linux.
func Supported() error { return errNotLinux }

// New fails: the divert needs Linux.
func New(Config) (*Divert, error) { return nil, errNotLinux }

// Close does nothing.
func (*Divert) Close() {}

// Sync fails: the divert needs Linux.
func (*Divert) Sync(context.Context, dataplane.DivertModel, []string) error { return errNotLinux }

// Cleanup does nothing.
func (*Divert) Cleanup(context.Context) error { return nil }

// Remove does nothing.
func Remove(string) (bool, error) { return false, nil }
