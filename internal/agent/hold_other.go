// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build !linux

package agent

import (
	"context"
	"errors"
)

func (h *Holder) listen(context.Context) error { return errors.New("nfqueue needs Linux") }
