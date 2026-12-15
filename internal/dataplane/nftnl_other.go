// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build !linux

package dataplane

import "context"

func newNFTNetlink() NFT { return unsupported{} }

func (unsupported) Read(context.Context) (*nftTable, error)             { return nil, errNotLinux }
func (unsupported) Apply(context.Context, []nftOp) error                { return errNotLinux }
func (unsupported) Counters(context.Context) (map[string]uint64, error) { return nil, errNotLinux }
