// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// canonicalListing sorts the top-level objects of an `nft list table`
// listing, so that two listings of the same ruleset compare equal no matter
// in which order the objects were created (in-place updates append new
// objects at the end).
func canonicalListing(listing string) string {
	var objs []string
	var cur strings.Builder
	depth := 0
	head, tail := "", ""
	for _, line := range strings.Split(listing, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case depth == 0:
			if t != "" {
				head += line + "\n"
			}
		case depth == 1 && t == "}":
			tail = line + "\n"
		case depth >= 1 && !(depth == 1 && t == ""):
			cur.WriteString(line + "\n")
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
		if depth == 1 && cur.Len() > 0 && !strings.HasSuffix(t, "{") {
			objs = append(objs, cur.String())
			cur.Reset()
		}
	}
	slices.Sort(objs)
	return head + strings.Join(objs, "") + tail
}

func needNFTOracle(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (scratch network namespaces)")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft (test oracle) not installed")
	}
}

// inScratch runs f in a new, empty network namespace (the calling
// goroutine's thread is discarded afterwards; nft children inherit it).
func inScratch(t *testing.T, f func() error) {
	t.Helper()
	if err := runInScratchNetns(f); err != nil {
		t.Fatal(err)
	}
}

func nftList(args ...string) (string, error) {
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

// normalizeListing makes two `nft -s list table` listings comparable: the
// objects are sorted (canonicalListing), wrapped element lists are joined,
// the items of every { ... } are sorted (anonymous sets carry no order), and
// set declarations made with typeof are reduced to the datatype nft derives
// from it (a set created over netlink has no typeof annotation; the kernel
// does not know about it).
func normalizeListing(l string) string {
	var lines []string
	for _, line := range strings.Split(l, "\n") {
		t := strings.TrimSpace(line)
		if len(lines) > 0 && strings.HasSuffix(strings.TrimSpace(lines[len(lines)-1]), ",") {
			lines[len(lines)-1] += " " + t
			continue
		}
		lines = append(lines, line)
	}
	braces := regexp.MustCompile(`\{ ([^{}]*) \}`)
	for i, line := range lines {
		line = strings.ReplaceAll(line, "typeof th dport : verdict", "type inet_service : verdict")
		line = strings.ReplaceAll(line, "typeof icmp id : verdict", "type inet_service : verdict")
		lines[i] = braces.ReplaceAllStringFunc(line, func(m string) string {
			items := strings.Split(m[2:len(m)-2], ", ")
			slices.Sort(items)
			return "{ " + strings.Join(items, ", ") + " }"
		})
	}
	return canonicalListing(strings.Join(lines, "\n"))
}

// TestNFTNetlinkMatchesGolden is the equivalence proof against the
// renderer's nft text (the golden files, which the previous agent loaded with
// `nft -f`). For every golden scenario, in scratch network namespaces:
//
//  1. the model is loaded over netlink (as the agent does), read back over
//     netlink and compared structurally: no difference;
//  2. the golden text is loaded with `nft -f` (as the previous agent did)
//     and read back over netlink: no difference to the model either, so an
//     upgraded agent adopts the old agent's table without a transaction;
//  3. the host's nft lists both tables identically (normalised, see
//     normalizeListing): nft's own parser and printer as the normaliser of
//     the golden text.
//
// It needs root and the host's nft (a test-only oracle) and is skipped
// otherwise.
func TestNFTNetlinkMatchesGolden(t *testing.T) {
	needNFTOracle(t)
	ctx := context.Background()
	for name, s := range goldenStates() {
		t.Run(name, func(t *testing.T) {
			d := render(t, s)
			n := newNFTNetlink()
			var viaNetlink, viaNFT string
			inScratch(t, func() error {
				if err := n.Apply(ctx, planNFT(d.Table, nil)); err != nil {
					return err
				}
				live, err := n.Read(ctx)
				if err != nil {
					return err
				}
				if ops := planNFT(d.Table, live); len(ops) != 0 {
					return fmt.Errorf("loaded over netlink, reads back differently:\n%s", opStrings(ops))
				}
				viaNetlink, err = nftList("-s", "list", "table", "inet", "berth")
				return err
			})
			inScratch(t, func() error {
				cmd := exec.Command("nft", "-f", "-")
				cmd.Stdin = strings.NewReader(d.NFT)
				if out, err := cmd.CombinedOutput(); err != nil {
					return fmt.Errorf("nft -f golden: %v: %s", err, out)
				}
				live, err := n.Read(ctx)
				if err != nil {
					return err
				}
				if ops := planNFT(d.Table, live); len(ops) != 0 {
					return fmt.Errorf("golden loaded with nft -f differs from the model:\n%s", opStrings(ops))
				}
				viaNFT, err = nftList("-s", "list", "table", "inet", "berth")
				return err
			})
			if a, b := normalizeListing(viaNetlink), normalizeListing(viaNFT); a != b {
				t.Fatalf("nft lists the netlink-loaded table differently from the golden loaded with nft -f:\n%s\n--- nft -f golden:\n%s", a, b)
			}
		})
	}
}

// TestSetKeyByteOrder pins the library internals setKeyByteOrder relies on
// (the queued batch of google/nftables' Conn, and the big-endian key byte
// order it always declares for anonymous sets): an anonymous host-order set
// (ct state) must go out declared host order, a network-order one (inet_proto)
// big endian. No kernel involved: the batch is captured with a test dial.
func TestSetKeyByteOrder(t *testing.T) {
	var sent []netlink.Message
	c, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		sent = append(sent, req...)
		var acks []netlink.Message
		for _, m := range req {
			acks = append(acks, netlink.Message{Header: netlink.Header{Type: netlink.Error, Sequence: m.Header.Sequence, PID: m.Header.PID}, Data: make([]byte, 4)})
		}
		return acks, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	tb := berthTable()
	ct := xCtStateIn(ctStateInvalid, ctStateUntracked)[1].Set
	proto := l4protoSet(4, true)
	proto.normalizeElems()
	lsCT, err := addSet(c, tb, ct, "")
	if err != nil {
		t.Fatal(err)
	}
	lsProto, err := addSet(c, tb, proto, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	orders := map[uint32]uint32{} // set id -> declared key byte order
	for _, m := range sent {
		if m.Header.Type != netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWSET) {
			continue
		}
		var id uint32
		var ud []byte
		for typ, val, _, rest, ok := nlaNext(m.Data[nfgenHdrLen:]); ok; typ, val, _, rest, ok = nlaNext(rest) {
			switch typ {
			case unix.NFTA_SET_ID:
				id = u32be(val)
			case nftaSetUserdata:
				ud = val
			}
		}
		for len(ud) >= 6 {
			if ud[0] == udataSetKeyByteOrder && ud[1] == 4 {
				orders[id] = binary.NativeEndian.Uint32(ud[2:6])
			}
			ud = ud[2+int(ud[1]):]
		}
	}
	if orders[lsCT.ID] != byteOrderHost || orders[lsProto.ID] != byteOrderBig || len(orders) != 2 {
		t.Fatalf("key byte orders by set id %v (ct state set %d, l4proto set %d)", orders, lsCT.ID, lsProto.ID)
	}
}
