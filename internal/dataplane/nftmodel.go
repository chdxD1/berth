// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// The structured model of the agent's nftables table and the pure diff that
// turns the live table into the desired one.
//
// Render produces an nftTable (sets with their elements, chains, rules as
// expression lists, exactly as the kernel stores them). The Linux dataplane
// reads the live table back over netlink into the same model and applies the
// operations of planNFT in one netlink batch (one atomic transaction). Nothing
// here touches the system; the netlink side is in nftnl_linux.go.
//
// The expressions mirror the kernel's (and libnftnl's) view: the comparison of
// live and desired is structural (expression by expression, sets by content),
// so it does not matter whether the live table was created by this code, by
// `nft -f` (an older agent) or with attributes in another order.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Kernel constants (linux/netfilter/nf_tables.h and friends), duplicated so
// that the pure model builds on every platform.
const (
	nftMetaMark    = 3  // NFT_META_MARK
	nftMetaIifname = 6  // NFT_META_IIFNAME
	nftMetaNfproto = 15 // NFT_META_NFPROTO
	nftMetaL4proto = 16 // NFT_META_L4PROTO

	nftCtState = 0 // NFT_CT_STATE

	nftPayloadNetwork   = 1 // NFT_PAYLOAD_NETWORK_HEADER
	nftPayloadTransport = 2 // NFT_PAYLOAD_TRANSPORT_HEADER

	nftCmpEq  = 0 // NFT_CMP_EQ
	nftCmpNeq = 1 // NFT_CMP_NEQ

	nftRegVerdict = 0 // NFT_REG_VERDICT
	nftReg1       = 1 // NFT_REG_1 (16-byte registers, as nft uses them)
	nftReg2       = 2
	nftReg3       = 3

	nfDrop                 = 0   // NF_DROP
	nfAccept               = 1   // NF_ACCEPT
	nftJump                = -3  // NFT_JUMP
	nftGoto                = -4  // NFT_GOTO
	nfprotoIPv4            = 2   // NFPROTO_IPV4
	nfprotoIPv6            = 10  // NFPROTO_IPV6
	nftNatSnat             = 0   // NFT_NAT_SNAT
	natRangeProtoSpecified = 0x2 // NF_NAT_RANGE_PROTO_SPECIFIED

	nftFibResultAddrType = 3 // NFT_FIB_RESULT_ADDRTYPE
	nftFibFlagDaddr      = 2 // NFTA_FIB_F_DADDR
	rtnLocal             = 2 // RTN_LOCAL

	nftNumgenInc     = 0 // NFT_NG_INCREMENTAL
	nftObjectCounter = 1 // NFT_OBJECT_COUNTER

	nftSetAnonymous = 0x1 // NFT_SET_ANONYMOUS
	nftSetConstant  = 0x2 // NFT_SET_CONSTANT
	nftSetInterval  = 0x4 // NFT_SET_INTERVAL
	nftSetMap       = 0x8 // NFT_SET_MAP

	// nft datatypes (nftables include/datatype.h), stored as the set key
	// type. The kernel ignores them; nft uses them to print elements.
	nftTypeInteger     = 4
	nftTypeIPv4Addr    = 7
	nftTypeIPv6Addr    = 8
	nftTypeInetProto   = 12
	nftTypeInetService = 13
	nftTypeICMPType    = 14
	nftTypeCTState     = 26
	nftTypeICMPv6Type  = 29

	nfInetPrerouting  = 0 // NF_INET_PRE_ROUTING
	nfInetForward     = 2 // NF_INET_FORWARD
	nfInetLocalOut    = 3 // NF_INET_LOCAL_OUT
	nfInetPostrouting = 4 // NF_INET_POST_ROUTING

	nftPrioRaw    = -300 // NF_IP_PRI_RAW
	nftPrioFilter = 0    // NF_IP_PRI_FILTER
	nftPrioSrcnat = 100  // NF_IP_PRI_NAT_SRC

	// nftMaxElemsPerMsg bounds the elements of one NEWSETELEM message: the
	// element list is one netlink attribute, whose length is a u16.
	nftMaxElemsPerMsg = 256
)

// nftTable is the content of the agent's table.
type nftTable struct {
	Counters []string // named counter objects
	Sets     []*nftSet
	Chains   []*nftChain
}

// nftSet is a named or anonymous set or verdict map.
type nftSet struct {
	Name    string // "" for an anonymous set in the desired model
	Flags   uint32 // nftSet* flags
	KeyType uint32 // nft datatype (display only, not compared)
	KeyLen  uint32
	Verdict bool // a verdict map (else a plain set)
	// Elems are the elements: keys, or (interval sets) inclusive ranges, in
	// key order. The kernel encoding (start / interval-end elements) is
	// derived from them by nftRawElems; live sets are decoded back into
	// ranges, so equal content compares equal however it was encoded.
	Elems []nftElem
	// hostOrder: the keys are in host byte order (ct state, numgen), which
	// nft needs to know to print them (display metadata only).
	hostOrder bool
	// userdata is the set's NFTA_SET_USERDATA as read back (nft display
	// metadata; never compared).
	userdata []byte
}

// nftElem is one key or inclusive key range with an optional verdict.
type nftElem struct {
	Key, KeyEnd []byte // KeyEnd == nil: a single key
	Verdict     *nftVerdict
}

type nftVerdict struct {
	Code  int32 // nfAccept, nfDrop, nftJump, nftGoto ...
	Chain string
}

func (v nftVerdict) String() string {
	switch v.Code {
	case nfAccept:
		return "accept"
	case nfDrop:
		return "drop"
	case nftJump:
		return "jump " + v.Chain
	case nftGoto:
		return "goto " + v.Chain
	}
	return fmt.Sprintf("verdict(%d)%s", v.Code, v.Chain)
}

func (s *nftSet) interval() bool { return s.Flags&nftSetInterval != 0 }

// nftChain is a regular chain (Base == nil) or a base chain.
type nftChain struct {
	Name  string
	Base  *nftBase
	Rules []nftRule
}

type nftBase struct {
	Type   string // filter | nat
	Hook   uint32
	Prio   int32
	Policy uint32 // nfAccept / nfDrop
}

func (b *nftBase) String() string {
	if b == nil {
		return "regular"
	}
	return fmt.Sprintf("type %s hook %d priority %d policy %d", b.Type, b.Hook, b.Prio, b.Policy)
}

// nftRule is one rule. Text is its nft syntax (desired rules only; logs).
type nftRule struct {
	Text  string
	Exprs []nftExpr
}

// nftExpr is one rule expression. Which fields are used depends on Op; the
// set mirrors what the kernel stores for each expression type.
type nftExpr struct {
	Op       string // meta metaset ct payload payloadset cmp bitwise lookup imm verdict nat numgen objref queue notrack fib
	Key      uint32 // meta/ct key, payload base, cmp op, nat type, numgen type, objref type, fib result
	Reg      uint32 // source register (lookup, cmp, bitwise, metaset, payloadset), dest register (meta, ct, payload, imm, numgen)
	Dreg     uint32 // bitwise destination; lookup destination (with Map; 0 = verdict)
	Off, Len uint32 // payload offset/length, bitwise length
	Data     []byte // cmp / immediate data, bitwise mask
	Xor      []byte // bitwise xor
	Name     string // lookup: named set; objref: object name
	Set      *nftSet
	Invert   bool        // lookup
	Map      bool        // lookup: writes the verdict register (vmap)
	Verdict  *nftVerdict // verdict
	Family   uint32      // nat
	NatRegs  [4]uint32   // nat: addr_min, addr_max, proto_min, proto_max (0 = absent)
	Flags    uint32      // nat flags, queue flags, fib flags, payloadset checksum flags
	Num      uint32      // queue num, numgen modulus, payloadset checksum type
	Total    uint32      // queue total, payloadset checksum offset
	NumgenOf uint32      // numgen offset
}

var metaKeyNames = map[uint32]string{nftMetaMark: "mark", nftMetaNfproto: "nfproto", nftMetaL4proto: "l4proto", nftMetaIifname: "iifname"}

func metaKeyName(k uint32) string {
	if n, ok := metaKeyNames[k]; ok {
		return n
	}
	return fmt.Sprintf("key%d", k)
}

// String is the canonical form of the expression (close to `nft --debug=netlink`).
// Two expressions are equal for the dataplane iff their strings are equal.
func (e nftExpr) String() string {
	switch e.Op {
	case "meta":
		return fmt.Sprintf("meta load %s => reg %d", metaKeyName(e.Key), e.Reg)
	case "metaset":
		return fmt.Sprintf("meta set %s with reg %d", metaKeyName(e.Key), e.Reg)
	case "ct":
		return fmt.Sprintf("ct load key%d => reg %d", e.Key, e.Reg)
	case "payload":
		return fmt.Sprintf("payload load %db @ base%d + %d => reg %d", e.Len, e.Key, e.Off, e.Reg)
	case "payloadset":
		return fmt.Sprintf("payload write reg %d => %db @ base%d + %d csum_type %d csum_off %d csum_flags %#x", e.Reg, e.Len, e.Key, e.Off, e.Num, e.Total, e.Flags)
	case "cmp":
		op := "eq"
		if e.Key == nftCmpNeq {
			op = "neq"
		} else if e.Key != nftCmpEq {
			op = fmt.Sprintf("op%d", e.Key)
		}
		return fmt.Sprintf("cmp %s reg %d 0x%s", op, e.Reg, hex.EncodeToString(e.Data))
	case "bitwise":
		return fmt.Sprintf("bitwise reg %d = ( reg %d & 0x%s ) ^ 0x%s len %d", e.Dreg, e.Reg, hex.EncodeToString(e.Data), hex.EncodeToString(e.Xor), e.Len)
	case "lookup":
		var b strings.Builder
		fmt.Fprintf(&b, "lookup reg %d set ", e.Reg)
		if e.Set != nil {
			b.WriteString(e.Set.canon())
		} else {
			b.WriteString("@" + e.Name)
		}
		if e.Map {
			fmt.Fprintf(&b, " dreg %d", e.Dreg)
		}
		if e.Invert {
			b.WriteString(" invert")
		}
		return b.String()
	case "imm":
		return fmt.Sprintf("immediate reg %d 0x%s", e.Reg, hex.EncodeToString(e.Data))
	case "verdict":
		if e.Verdict == nil {
			return "verdict ?"
		}
		return "verdict " + e.Verdict.String()
	case "nat":
		// the kernel stores (and dumps) a missing max register as the min one
		r := e.NatRegs
		if r[1] == 0 {
			r[1] = r[0]
		}
		if r[3] == 0 {
			r[3] = r[2]
		}
		return fmt.Sprintf("nat type %d family %d addr_min reg %d addr_max reg %d proto_min reg %d proto_max reg %d flags %#x",
			e.Key, e.Family, r[0], r[1], r[2], r[3], e.Flags)
	case "numgen":
		return fmt.Sprintf("numgen reg %d = type %d mod %d offset %d", e.Reg, e.Key, e.Num, e.NumgenOf)
	case "objref":
		return fmt.Sprintf("objref type %d name %s", e.Key, e.Name)
	case "queue":
		return fmt.Sprintf("queue num %d total %d flags %#x", e.Num, e.Total, e.Flags)
	case "notrack":
		return "notrack"
	case "fib":
		return fmt.Sprintf("fib flags %#x result %d => reg %d", e.Flags, e.Key, e.Reg)
	}
	return "unknown " + e.Op
}

// canon is the canonical form of a set's definition and content. The nft
// datatype (KeyType) is left out on purpose: the kernel ignores it, and nft
// stores a different one for `typeof` declarations than for `type`.
func (s *nftSet) canon() string {
	var b strings.Builder
	fmt.Fprintf(&b, "{flags %#x keylen %d verdict %v :", s.Flags, s.KeyLen, s.Verdict)
	for _, e := range s.Elems {
		b.WriteString(" " + hex.EncodeToString(e.Key))
		if s.interval() {
			hi := e.KeyEnd
			if hi == nil {
				hi = e.Key
			}
			b.WriteString("-" + hex.EncodeToString(hi))
		}
		if e.Verdict != nil {
			b.WriteString(":" + e.Verdict.String())
		}
	}
	b.WriteString(" }")
	return b.String()
}

func (r nftRule) canon() string {
	parts := make([]string, len(r.Exprs))
	for i, e := range r.Exprs {
		parts[i] = e.String()
	}
	return strings.Join(parts, "; ")
}

func (c *nftChain) rulesCanon() []string {
	out := make([]string, len(c.Rules))
	for i, r := range c.Rules {
		out[i] = r.canon()
	}
	return out
}

// normalizeElems sorts the elements by key (anonymous and plain sets carry
// no order in the kernel) so that content comparisons are order independent.
func (s *nftSet) normalizeElems() {
	slices.SortFunc(s.Elems, func(a, b nftElem) int { return bytes.Compare(a.Key, b.Key) })
}

// nftRawElem is an element as the kernel stores it in an interval set: a
// start element (with the verdict) or an interval-end element.
type nftRawElem struct {
	Key     []byte
	End     bool // NFT_SET_ELEM_INTERVAL_END
	Verdict *nftVerdict
}

func isMaxKey(k []byte) bool {
	for _, b := range k {
		if b != 0xff {
			return false
		}
	}
	return true
}

func isZeroKey(k []byte) bool {
	for _, b := range k {
		if b != 0 {
			return false
		}
	}
	return true
}

// keyAdd1 returns k+1 (big endian; the caller excludes the maximum).
func keyAdd1(k []byte) []byte {
	out := slices.Clone(k)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

// keySub1 returns k-1 (big endian; the caller excludes zero).
func keySub1(k []byte) []byte {
	out := slices.Clone(k)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]--
		if out[i] != 0xff {
			break
		}
	}
	return out
}

// nftRawElems encodes the elements for the kernel the way nft does: for an
// interval set every range [lo, hi] becomes a start element lo and, unless
// hi is the maximum key, an interval-end element hi+1 (end-exclusive). A
// named set gets a leading interval-end element at 0 when the first range
// does not start there, and keeps the end element of a range even when the
// next range starts right after it; an anonymous set drops such redundant
// end elements. Plain sets are their keys.
func (s *nftSet) nftRawElems() []nftRawElem {
	if !s.interval() {
		out := make([]nftRawElem, len(s.Elems))
		for i, e := range s.Elems {
			out[i] = nftRawElem{Key: e.Key, Verdict: e.Verdict}
		}
		return out
	}
	anon := s.Flags&nftSetAnonymous != 0
	var out []nftRawElem
	if len(s.Elems) > 0 && !isZeroKey(s.Elems[0].Key) && !anon {
		out = append(out, nftRawElem{Key: make([]byte, len(s.Elems[0].Key)), End: true})
	}
	for i, e := range s.Elems {
		hi := e.KeyEnd
		if hi == nil {
			hi = e.Key
		}
		out = append(out, nftRawElem{Key: e.Key, Verdict: e.Verdict})
		if isMaxKey(hi) {
			continue
		}
		end := keyAdd1(hi)
		if anon && i+1 < len(s.Elems) && bytes.Equal(s.Elems[i+1].Key, end) {
			continue
		}
		out = append(out, nftRawElem{Key: end, End: true})
	}
	return out
}

// elemsFromRaw decodes kernel elements of an interval set back into
// inclusive ranges (any element order; redundant interval-end elements, such
// as nft's leading end element at 0, are ignored).
func elemsFromRaw(raw []nftRawElem) []nftElem {
	rs := slices.Clone(raw)
	slices.SortStableFunc(rs, func(a, b nftRawElem) int {
		if c := bytes.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		// an end element closes a range before a start opens the next one
		switch {
		case a.End && !b.End:
			return -1
		case !a.End && b.End:
			return 1
		}
		return 0
	})
	var out []nftElem
	open := false
	for _, r := range rs {
		if open && (r.End || !bytes.Equal(r.Key, out[len(out)-1].Key)) {
			out[len(out)-1].KeyEnd = keySub1(r.Key)
			open = false
		}
		if !r.End {
			out = append(out, nftElem{Key: slices.Clone(r.Key), Verdict: r.Verdict})
			open = true
		}
	}
	if open {
		out[len(out)-1].KeyEnd = bytes.Repeat([]byte{0xff}, len(out[len(out)-1].Key))
	}
	return out
}

// nftOpKind enumerates the operations of an update.
type nftOpKind int

const (
	opAddTable nftOpKind = iota
	opDelTable
	opAddCounter
	opAddChain
	opFlushChain
	opFlushSet
	opDelSet
	opAddSet
	opAddElems
	opAddRule
	opDelChain
	opDelCounter
)

// nftOp is one operation of the transaction planNFT returns.
type nftOp struct {
	Kind  nftOpKind
	Name  string // counter / chain / set name
	Chain *nftChain
	Set   *nftSet
	Rule  *nftRule
}

func (o nftOp) String() string {
	t := NFTFamily + " " + NFTTable
	switch o.Kind {
	case opAddTable:
		return "add table " + t
	case opDelTable:
		return "delete table " + t
	case opAddCounter:
		return "add counter " + t + " " + o.Name
	case opDelCounter:
		return "delete counter " + t + " " + o.Name
	case opAddChain:
		if o.Chain.Base != nil {
			return "add chain " + t + " " + o.Name + " { " + o.Chain.Base.String() + " }"
		}
		return "add chain " + t + " " + o.Name
	case opDelChain:
		return "delete chain " + t + " " + o.Name
	case opFlushChain:
		return "flush chain " + t + " " + o.Name
	case opAddSet:
		return fmt.Sprintf("add set %s %s (%d elements)", t, o.Name, len(o.Set.Elems))
	case opDelSet:
		return "delete set " + t + " " + o.Name
	case opFlushSet:
		return "flush set " + t + " " + o.Name
	case opAddElems:
		return fmt.Sprintf("add element %s %s (%d elements)", t, o.Name, len(o.Set.Elems))
	case opAddRule:
		txt := o.Rule.Text
		if txt == "" {
			txt = o.Rule.canon()
		}
		return "add rule " + t + " " + o.Name + " " + txt
	}
	return "?"
}

// planNFT returns the operations that turn live (nil: no table) into want
// (nil: no table), to be applied as one transaction, or nothing when the live
// table already is the desired one.
//
// The table is never deleted and re-created while it should exist, and an
// existing base chain is kept (its rules are replaced): deleting a base chain
// unregisters its netfilter hook, which makes the kernel drop every packet
// held in an nfqueue (hack/spike/NOTES.md, docs/leak-protection.md). Counters are only added or deleted,
// never re-created, so they keep their values. A set whose definition
// changed is re-created, a set whose elements changed is flushed and
// refilled, a chain whose rules changed is flushed and refilled; chains and
// sets that are no longer wanted are deleted after everything referencing
// them is gone.
func planNFT(want, live *nftTable) []nftOp {
	if want == nil {
		if live == nil {
			return nil
		}
		return []nftOp{{Kind: opDelTable}}
	}
	var ops []nftOp
	if live == nil {
		live = &nftTable{}
		ops = append(ops, nftOp{Kind: opAddTable})
	}
	liveSets := map[string]*nftSet{}
	for _, s := range live.Sets {
		liveSets[s.Name] = s
	}
	liveChains := map[string]*nftChain{}
	for _, c := range live.Chains {
		liveChains[c.Name] = c
	}
	wantSets := map[string]*nftSet{}
	for _, s := range want.Sets {
		wantSets[s.Name] = s
	}
	wantChains := map[string]*nftChain{}
	for _, c := range want.Chains {
		wantChains[c.Name] = c
	}

	// sets: unchanged, refilled, re-created, new, stale
	defOf := func(s *nftSet) string {
		return fmt.Sprintf("%#x/%d/%v", s.Flags, s.KeyLen, s.Verdict)
	}
	recreate := map[string]bool{} // live sets that must go (stale or new definition)
	refill := map[string]bool{}
	for _, s := range live.Sets {
		w, ok := wantSets[s.Name]
		switch {
		case !ok || defOf(w) != defOf(s):
			recreate[s.Name] = true
		case w.canon() != s.canon():
			refill[s.Name] = true
		}
	}
	// chains whose rules must be replaced: changed, referencing a set that
	// is re-created, base chains with another hook (re-registered), stale
	rewrite := map[string]bool{}
	reregister := map[string]bool{}
	for _, c := range live.Chains {
		w, ok := wantChains[c.Name]
		if !ok {
			if len(c.Rules) > 0 {
				rewrite[c.Name] = true
			}
			continue
		}
		if (w.Base == nil) != (c.Base == nil) || (w.Base != nil && (w.Base.Type != c.Base.Type || w.Base.Hook != c.Base.Hook || w.Base.Prio != c.Base.Prio)) {
			reregister[c.Name] = true
			rewrite[c.Name] = true
			continue
		}
		if !slices.Equal(w.rulesCanon(), c.rulesCanon()) {
			rewrite[c.Name] = true
			continue
		}
		for _, r := range c.Rules {
			for _, e := range r.Exprs {
				if e.Op == "lookup" && e.Set == nil && recreate[e.Name] {
					rewrite[c.Name] = true
				}
			}
		}
	}

	liveCounters := map[string]bool{}
	for _, n := range live.Counters {
		liveCounters[n] = true
	}
	wantCounters := map[string]bool{}
	for _, n := range want.Counters {
		wantCounters[n] = true
		if !liveCounters[n] {
			ops = append(ops, nftOp{Kind: opAddCounter, Name: n})
		}
	}
	for _, c := range want.Chains {
		lc, ok := liveChains[c.Name]
		switch {
		case !ok:
			ops = append(ops, nftOp{Kind: opAddChain, Name: c.Name, Chain: c})
		case c.Base != nil && !reregister[c.Name] && lc.Base.Policy != c.Base.Policy:
			// policy update of an existing base chain (keeps the hook)
			ops = append(ops, nftOp{Kind: opAddChain, Name: c.Name, Chain: c})
		}
	}
	for _, c := range live.Chains {
		if rewrite[c.Name] {
			ops = append(ops, nftOp{Kind: opFlushChain, Name: c.Name})
		}
	}
	for _, c := range live.Chains {
		if reregister[c.Name] {
			// only reachable for a table that was edited by hand
			ops = append(ops, nftOp{Kind: opDelChain, Name: c.Name}, nftOp{Kind: opAddChain, Name: c.Name, Chain: wantChains[c.Name]})
		}
	}
	for _, s := range live.Sets {
		if refill[s.Name] {
			ops = append(ops, nftOp{Kind: opFlushSet, Name: s.Name})
		}
	}
	for _, s := range live.Sets {
		if recreate[s.Name] {
			ops = append(ops, nftOp{Kind: opDelSet, Name: s.Name})
		}
	}
	for _, s := range want.Sets {
		if _, ok := liveSets[s.Name]; !ok || recreate[s.Name] {
			ops = append(ops, nftOp{Kind: opAddSet, Name: s.Name, Set: s})
		} else if refill[s.Name] && len(s.Elems) > 0 {
			ops = append(ops, nftOp{Kind: opAddElems, Name: s.Name, Set: s})
		}
	}
	for _, c := range want.Chains {
		if _, ok := liveChains[c.Name]; ok && !rewrite[c.Name] {
			continue
		}
		for i := range c.Rules {
			ops = append(ops, nftOp{Kind: opAddRule, Name: c.Name, Chain: c, Rule: &c.Rules[i]})
		}
	}
	// stale chains: regular ones first (base chains of an older layout last)
	for _, base := range []bool{false, true} {
		for _, c := range live.Chains {
			if _, ok := wantChains[c.Name]; !ok && (c.Base != nil) == base {
				ops = append(ops, nftOp{Kind: opDelChain, Name: c.Name})
			}
		}
	}
	for _, n := range live.Counters {
		if !wantCounters[n] {
			ops = append(ops, nftOp{Kind: opDelCounter, Name: n})
		}
	}
	return ops
}

// ---- expression constructors (what nft generates for each construct) ----

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }

// hostU32 is a 32-bit value in host byte order (marks, ct state, numgen
// results are host order in the kernel; addresses, ports and ICMP ids are
// network order).
func hostU32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func addrBytes(a netip.Addr) []byte { return a.AsSlice() }

func xMeta(key uint32) nftExpr { return nftExpr{Op: "meta", Key: key, Reg: nftReg1} }

func xCmp(op uint32, data []byte) nftExpr {
	return nftExpr{Op: "cmp", Key: op, Reg: nftReg1, Data: data}
}

func xPayload(base, off, l uint32) nftExpr {
	return nftExpr{Op: "payload", Key: base, Off: off, Len: l, Reg: nftReg1}
}

func xVerdict(code int32, chain string) nftExpr {
	return nftExpr{Op: "verdict", Verdict: &nftVerdict{Code: code, Chain: chain}}
}

func xObjref(name string) nftExpr { return nftExpr{Op: "objref", Key: nftObjectCounter, Name: name} }

func xLookupNamed(name string, vmap bool) nftExpr {
	return nftExpr{Op: "lookup", Reg: nftReg1, Name: name, Map: vmap}
}

func xLookupAnon(s *nftSet, vmap, invert bool) nftExpr {
	s.normalizeElems()
	return nftExpr{Op: "lookup", Reg: nftReg1, Set: s, Map: vmap, Invert: invert}
}

// xNfproto is the dependency nft adds before the first ip / ip6 match of a
// rule in an inet table.
func xNfproto(fam int) []nftExpr {
	p := byte(nfprotoIPv4)
	if fam == 6 {
		p = nfprotoIPv6
	}
	return []nftExpr{xMeta(nftMetaNfproto), xCmp(nftCmpEq, []byte{p})}
}

// xAddr loads the source or destination address of family fam.
func xAddr(fam int, src bool) nftExpr {
	if fam == 4 {
		if src {
			return xPayload(nftPayloadNetwork, 12, 4)
		}
		return xPayload(nftPayloadNetwork, 16, 4)
	}
	if src {
		return xPayload(nftPayloadNetwork, 8, 16)
	}
	return xPayload(nftPayloadNetwork, 24, 16)
}

func anonSet(keyType, keyLen uint32, keys ...[]byte) *nftSet {
	s := &nftSet{Flags: nftSetAnonymous | nftSetConstant, KeyType: keyType, KeyLen: keyLen}
	for _, k := range keys {
		s.Elems = append(s.Elems, nftElem{Key: k})
	}
	return s
}

func byteKeys(vs ...byte) [][]byte {
	out := make([][]byte, len(vs))
	for i, v := range vs {
		out[i] = []byte{v}
	}
	return out
}

// l4protoSet is `{ tcp, udp, sctp, icmp }` (icmpv6 for IPv6), as inet_proto.
func l4protoSet(fam int, withICMP bool) *nftSet {
	ps := []byte{6, 17, 132}
	if withICMP {
		if fam == 6 {
			ps = append(ps, 58)
		} else {
			ps = append(ps, 1)
		}
	}
	return anonSet(nftTypeInetProto, 1, byteKeys(ps...)...)
}

// xSaddr4Set is `ip saddr set <addr>`: the address is written with an update
// of the IPv4 header checksum and, for TCP and UDP, of the pseudo header
// checksum (flag 1, NFT_PAYLOAD_L4CSUM_PSEUDOHDR; ignored for ICMP).
func xSaddr4Set(addr netip.Addr) []nftExpr {
	return []nftExpr{
		{Op: "imm", Reg: nftReg1, Data: addrBytes(addr)},
		{Op: "payloadset", Key: nftPayloadNetwork, Off: 12, Len: 4, Reg: nftReg1, Num: 1, Total: 10, Flags: 1},
	}
}

// xL4protoIn is `meta l4proto [!=] { tcp, udp, sctp, icmp[v6] }`.
func xL4protoIn(fam int, withICMP, invert bool) []nftExpr {
	return []nftExpr{xMeta(nftMetaL4proto), xLookupAnon(l4protoSet(fam, withICMP), false, invert)}
}

// ct state bits (host order u32)
const (
	ctStateInvalid   = 1
	ctStateNew       = 8
	ctStateUntracked = 64
)

// xCtStateIn is `ct state { ... }`.
func xCtStateIn(bits ...uint32) []nftExpr {
	keys := make([][]byte, len(bits))
	for i, b := range bits {
		keys[i] = hostU32(b)
	}
	s := anonSet(nftTypeCTState, 4, keys...)
	s.hostOrder = true
	return []nftExpr{{Op: "ct", Key: nftCtState, Reg: nftReg1}, xLookupAnon(s, false, false)}
}

// xCtStateIs is `ct state new` (a single bit: nft emits a bitwise test).
func xCtStateIs(bit uint32) []nftExpr {
	return []nftExpr{
		{Op: "ct", Key: nftCtState, Reg: nftReg1},
		{Op: "bitwise", Reg: nftReg1, Dreg: nftReg1, Len: 4, Data: hostU32(bit), Xor: hostU32(0)},
		xCmp(nftCmpNeq, hostU32(0)),
	}
}

// xSnat is `snat ip|ip6 to ADDR:LO-HI` (the l4proto dependency is the caller's).
func xSnat(fam int, addr netip.Addr, r PortRange) []nftExpr {
	nf := uint32(nfprotoIPv4)
	if fam == 6 {
		nf = nfprotoIPv6
	}
	ex := []nftExpr{
		{Op: "imm", Reg: nftReg1, Data: addrBytes(addr)},
		{Op: "imm", Reg: nftReg2, Data: be16(r.Start)},
	}
	nat := nftExpr{Op: "nat", Key: nftNatSnat, Family: nf, NatRegs: [4]uint32{nftReg1, 0, nftReg2, 0}, Flags: natRangeProtoSpecified}
	if r.End != r.Start {
		ex = append(ex, nftExpr{Op: "imm", Reg: nftReg3, Data: be16(r.End)})
		nat.NatRegs[3] = nftReg3
	}
	return append(ex, nat)
}

// xNumgenVmap is `numgen inc mod N vmap { 0 : jump c0, ... }`.
func xNumgenVmap(chains []string) []nftExpr {
	m := &nftSet{Flags: nftSetAnonymous | nftSetConstant | nftSetMap, KeyType: nftTypeInteger, KeyLen: 4, Verdict: true, hostOrder: true}
	for i, c := range chains {
		m.Elems = append(m.Elems, nftElem{Key: hostU32(uint32(i)), Verdict: &nftVerdict{Code: nftJump, Chain: c}})
	}
	return []nftExpr{{Op: "numgen", Key: nftNumgenInc, Reg: nftReg1, Num: uint32(len(chains))}, xLookupAnon(m, true, false)}
}

// xMarkSet is `meta mark set meta mark and MASK or VALUE`.
func xMarkSet(and, or uint32) []nftExpr {
	return []nftExpr{
		xMeta(nftMetaMark),
		{Op: "bitwise", Reg: nftReg1, Dreg: nftReg1, Len: 4, Data: hostU32(and), Xor: hostU32(or)},
		{Op: "metaset", Key: nftMetaMark, Reg: nftReg1},
	}
}

// xIifname is `iifname "NAME"`, or `iifname != "NAME"` with invert (the name
// padded to IFNAMSIZ).
func xIifname(name string, invert bool) []nftExpr {
	b := make([]byte, 16)
	copy(b, name)
	op := uint32(nftCmpEq)
	if invert {
		op = nftCmpNeq
	}
	return []nftExpr{xMeta(nftMetaIifname), xCmp(op, b)}
}

// xFibDaddrLocal is `fib daddr type local`.
func xFibDaddrLocal() []nftExpr {
	return []nftExpr{{Op: "fib", Key: nftFibResultAddrType, Flags: nftFibFlagDaddr, Reg: nftReg1}, xCmp(nftCmpEq, hostU32(rtnLocal))}
}

func xQueue(num uint16) nftExpr { return nftExpr{Op: "queue", Num: uint32(num), Total: 1} }
