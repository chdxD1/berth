// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package agent

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/go-logr/logr"

	"github.com/chdxD1/berth/internal/dataplane"
)

// Holder implements onUnavailable: Hold. The guard queues new flows of a
// selected pod to an egress without an active block to nfqueue Queue (no
// bypass: without a listener the kernel drops them). The Holder keeps each
// packet, triggers a sync (which claims a block and applies the SNAT rule in
// place, without unregistering hooks) and, once the applied state gives the
// packet's egress an active block, accepts it: the kernel continues with the
// hooks after the guard, i.e. nat postrouting with the fresh rule. Packets
// still held after Timeout are dropped; at most Max are held.
type Holder struct {
	Queue   uint16
	Timeout time.Duration
	Max     int
	Log     logr.Logger
	Trigger func()
	Now     func() time.Time
	// Verdict delivers a verdict to the kernel (set by the nfqueue binding).
	Verdict func(id uint32, accept bool) error

	mu          sync.Mutex
	state       dataplane.State
	held        []heldPkt
	lastTrigger time.Time
}

type heldPkt struct {
	id       uint32
	src, dst netip.Addr
	egress   string
	fam      int
	at       time.Time
}

func (h *Holder) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// parseAddrs returns source and destination of an IPv4 or IPv6 packet.
func parseAddrs(p []byte) (netip.Addr, netip.Addr, bool) {
	if len(p) < 1 {
		return netip.Addr{}, netip.Addr{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			break
		}
		return netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), true
	case 6:
		if len(p) < 40 {
			break
		}
		return netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])), true
	}
	return netip.Addr{}, netip.Addr{}, false
}

type holdDecision int

const (
	holdKeep holdDecision = iota
	holdAccept
	holdDrop
)

// decide is the pure verdict for one packet against the applied state:
// accept when its egress now has an active block (the SNAT rule exists) or
// when it is not ours any more; drop when the egress' policy is now Drop;
// keep holding otherwise.
func decide(st dataplane.State, src, dst netip.Addr) (holdDecision, dataplane.Resolution) {
	r := dataplane.Resolve(st, src, dst)
	switch {
	case r.Egress == "":
		return holdAccept, r
	case r.Active:
		return holdAccept, r
	case r.Policy == dataplane.UnavailableHold:
		return holdKeep, r
	case r.Policy == dataplane.UnavailableDrop:
		return holdDrop, r
	}
	return holdAccept, r // Allow: falls through to the CNI, as the ruleset now says
}

func famLabel(f int) string { return fmt.Sprintf("IPv%d", f) }

func (h *Holder) verdict(p heldPkt, accept bool, result string) {
	h.mu.Lock()
	vfn := h.Verdict
	h.mu.Unlock()
	if vfn != nil {
		if err := vfn(p.id, accept); err != nil {
			h.Log.V(1).Info("nfqueue verdict failed (packet already gone?)", "id", p.id, "error", err.Error())
		}
	}
	holdPackets.WithLabelValues(p.egress, famLabel(p.fam), result).Inc()
	if result == "released" {
		holdLatency.Observe(h.now().Sub(p.at).Seconds())
	}
}

// OnPacket handles one queued packet.
func (h *Holder) OnPacket(id uint32, payload []byte) {
	src, dst, ok := parseAddrs(payload)
	h.mu.Lock()
	if !ok {
		h.mu.Unlock()
		h.verdict(heldPkt{id: id}, false, "dropped")
		return
	}
	d, r := decide(h.state, src.Unmap(), dst.Unmap())
	p := heldPkt{id: id, src: src, dst: dst, egress: r.Egress, fam: famOfAddr(src.Unmap()), at: h.now()}
	switch d {
	case holdAccept:
		h.mu.Unlock()
		h.verdict(p, true, map[bool]string{true: "released", false: "passed"}[r.Active])
		return
	case holdDrop:
		h.mu.Unlock()
		h.verdict(p, false, "dropped")
		return
	}
	if h.Max > 0 && len(h.held) >= h.Max {
		h.mu.Unlock()
		h.verdict(p, false, "overflow")
		return
	}
	h.held = append(h.held, p)
	trigger := h.now().Sub(h.lastTrigger) > 200*time.Millisecond
	if trigger {
		h.lastTrigger = h.now()
	}
	h.mu.Unlock()
	if trigger && h.Trigger != nil {
		h.Trigger() // claim a block for this egress now (rate limited)
	}
}

// SetState re-evaluates every held packet against a newly applied state.
func (h *Holder) SetState(st dataplane.State) {
	h.mu.Lock()
	h.state = st
	var keep []heldPkt
	type v struct {
		p      heldPkt
		accept bool
		result string
	}
	var out []v
	for _, p := range h.held {
		d, r := decide(st, p.src, p.dst)
		switch d {
		case holdKeep:
			keep = append(keep, p)
		case holdAccept:
			out = append(out, v{p, true, map[bool]string{true: "released", false: "passed"}[r.Active]})
		case holdDrop:
			out = append(out, v{p, false, "dropped"})
		}
	}
	h.held = keep
	h.mu.Unlock()
	for _, x := range out {
		h.verdict(x.p, x.accept, x.result)
	}
	if len(out) > 0 {
		h.Log.Info("released held packets", "count", len(out), "stillHeld", len(keep))
	}
}

// Sweep drops packets held longer than Timeout.
func (h *Holder) Sweep() int {
	h.mu.Lock()
	now := h.now()
	var keep, expired []heldPkt
	for _, p := range h.held {
		if now.Sub(p.at) >= h.Timeout {
			expired = append(expired, p)
		} else {
			keep = append(keep, p)
		}
	}
	h.held = keep
	h.mu.Unlock()
	for _, p := range expired {
		h.verdict(p, false, "timeout")
	}
	if len(expired) > 0 {
		h.Log.Info("dropped held packets after the hold timeout (no port block could be applied in time)", "count", len(expired), "timeout", h.Timeout.String())
	}
	return len(expired)
}

// Held returns the number of packets currently held.
func (h *Holder) Held() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.held)
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (*Holder) NeedLeaderElection() bool { return false }

// Start implements manager.Runnable: binds the nfqueue (retrying) and sweeps.
func (h *Holder) Start(ctx context.Context) error {
	go func() {
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.Sweep()
			}
		}
	}()
	for {
		err := h.listen(ctx)
		if ctx.Err() != nil {
			return nil
		}
		h.Log.Error(err, "nfqueue listener stopped; held packets are dropped by the kernel until it is back", "queue", h.Queue)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}
