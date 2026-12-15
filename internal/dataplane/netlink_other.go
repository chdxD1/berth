// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build !linux

package dataplane

import (
	"context"
	"errors"
)

var errNotLinux = errors.New("the linux dataplane needs Linux")

type unsupported struct{}

func newRTNL() Netlink { return unsupported{} }

func newCTNetlink() Conntrack { return unsupported{} }

func (unsupported) Links(context.Context) ([]LinkFact, error)             { return nil, errNotLinux }
func (unsupported) DefaultDev(context.Context, int) (string, error)       { return "", errNotLinux }
func (unsupported) Owned(context.Context, int) (Current, error)           { return Current{}, errNotLinux }
func (unsupported) Do(context.Context, Op) error                          { return errNotLinux }
func (unsupported) IsNotFound(error) bool                                 { return false }
func (unsupported) LocalRuleLast(context.Context, int, int) (bool, error) { return false, errNotLinux }
func (unsupported) Dump(context.Context, ctFilter, func(*ctFlow)) (ctDumpStats, error) {
	return ctDumpStats{}, errNotLinux
}
func (unsupported) Delete(context.Context, []ctFlow) (int, error) { return 0, errNotLinux }

func runInScratchNetns(func() error) error { return errNotLinux }
