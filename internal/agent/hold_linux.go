// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package agent

import (
	"context"
	"errors"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
)

// listen binds the queue and feeds packets to OnPacket until ctx ends or the
// socket fails. No fail-open flag: when the queue is full or nobody listens,
// the kernel drops (never leaks).
func (h *Holder) listen(ctx context.Context) error {
	max := uint32(h.Max)
	if max == 0 {
		max = 1024
	}
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      h.Queue,
		MaxPacketLen: 64, // enough for the IPv4/IPv6 header
		MaxQueueLen:  max,
		Copymode:     nfqueue.NfQnlCopyPacket,
		WriteTimeout: time.Second,
	})
	if err != nil {
		return err
	}
	defer nf.Close()
	_ = nf.SetOption(netlink.NoENOBUFS, true)
	h.mu.Lock()
	h.Verdict = func(id uint32, accept bool) error {
		v := nfqueue.NfDrop
		if accept {
			v = nfqueue.NfAccept
		}
		return nf.SetVerdict(id, v)
	}
	h.mu.Unlock()
	failed := make(chan error, 1)
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	err = nf.RegisterWithErrorFunc(lctx, func(a nfqueue.Attribute) int {
		if a.PacketID == nil {
			return 0
		}
		var p []byte
		if a.Payload != nil {
			p = *a.Payload
		}
		h.OnPacket(*a.PacketID, p)
		return 0
	}, func(e error) int {
		if lctx.Err() != nil {
			return 1
		}
		var ne *netlink.OpError
		if errors.As(e, &ne) {
			h.Log.V(1).Info("nfqueue", "error", e.Error())
			return 0 // e.g. ENOENT for a verdict on a packet the kernel already dropped
		}
		select {
		case failed <- e:
		default:
		}
		return 1
	})
	if err != nil {
		return err
	}
	h.Log.Info("holding packets for egresses without a port block (onUnavailable: Hold)", "queue", h.Queue, "timeout", h.Timeout.String(), "max", max)
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}
