// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

package dataplane

// nftables over netlink: the agent's table is read back into the model of
// nftmodel.go and updated with the operations of planNFT in one netlink batch
// (one transaction), using github.com/google/nftables. No nft binary.
//
// Library gaps filled here (google/nftables v0.3.0):
//   - Reading sets: the library's set decoder overwrites the key type and
//     length of verdict maps with the data type, and its element decoder
//     drops verdicts. Sets and elements are dumped with the raw netfilter
//     socket helpers of ctnetlink_linux.go and decoded here.
//   - Anonymous sets larger than one netlink message: the library refuses
//     to add elements to an anonymous set after creating it, and sends all
//     elements of AddSet in one attribute whose u16 length silently wraps
//     above 64 KiB. Elements go out in chunks of nftMaxElemsPerMsg; further
//     chunks of an anonymous set are added through a non-anonymous copy of
//     the library's Set (same "__set%d" name and transaction id, which is how
//     the kernel finds it). For a constant set the kernel enforces the
//     declared size as the element limit, so the size is the full count.
//   - Key byte order of anonymous sets: the library always declares an
//     anonymous set's keys big endian in the set's userdata (nft display
//     metadata, ignored by the kernel), so nft would print host-order keys
//     (ct state, numgen) byte-swapped. The value is corrected in the NEWSET
//     message the library queued (setKeyByteOrder).
//   - Large batches: the socket buffers are raised (SO_SNDBUFFORCE /
//     SO_RCVBUFFORCE, as nft does) so that a big transaction and its acks fit.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const (
	nftaSetTable    = 1 // NFTA_SET_TABLE
	nftaSetName     = 2
	nftaSetFlags    = 3
	nftaSetKeyType  = 4
	nftaSetKeyLen   = 5
	nftaSetDataType = 6
	nftaSetDataLen  = 7
	nftaSetUserdata = 13 // NFTA_SET_USERDATA

	nftaSetElemListTable    = 1 // NFTA_SET_ELEM_LIST_TABLE
	nftaSetElemListSet      = 2
	nftaSetElemListElements = 3
	nftaListElem            = 1 // NFTA_LIST_ELEM
	nftaSetElemKey          = 1 // NFTA_SET_ELEM_KEY
	nftaSetElemData         = 2
	nftaSetElemFlags        = 3
	nftaDataValue           = 1 // NFTA_DATA_VALUE
	nftaDataVerdict         = 2
	nftaVerdictCode         = 1 // NFTA_VERDICT_CODE
	nftaVerdictChain        = 2

	nftDataVerdict        = 0xffffff00 // NFT_DATA_VERDICT
	nftSetElemIntervalEnd = 1          // NFT_SET_ELEM_INTERVAL_END

	// socket buffers for big transactions (forced with CAP_NET_ADMIN)
	nftSockBuf = 16 << 20
)

var be = binary.BigEndian

// nftNetlink is the real NFT.
type nftNetlink struct{ seq atomic.Uint32 }

func newNFTNetlink() NFT {
	n := &nftNetlink{}
	n.seq.Store(uint32(time.Now().UnixNano()))
	return n
}

func berthTable() *nftables.Table {
	return &nftables.Table{Name: NFTTable, Family: nftables.TableFamilyINet}
}

func bigBuffers(c *netlink.Conn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	_ = rc.Control(func(fd uintptr) {
		for _, o := range [][2]int{{unix.SO_SNDBUFFORCE, unix.SO_SNDBUF}, {unix.SO_RCVBUFFORCE, unix.SO_RCVBUF}} {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o[0], nftSockBuf) != nil {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, o[1], nftSockBuf)
			}
		}
	})
	return nil
}

func nftConn() (*nftables.Conn, error) {
	return nftables.New(nftables.AsLasting(), nftables.WithSockOptions(bigBuffers))
}

func isNFTNotFound(err error) bool {
	return errors.Is(err, unix.ENOENT) || (err != nil && strings.Contains(err.Error(), "no such file or directory"))
}

// Read implements NFT.
func (n *nftNetlink) Read(ctx context.Context) (*nftTable, error) {
	c, err := nftConn()
	if err != nil {
		return nil, err
	}
	defer c.CloseLasting()
	t := berthTable()
	if _, err := c.ListTableOfFamily(NFTTable, nftables.TableFamilyINet); err != nil {
		if isNFTNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("nft: list table: %w", err)
	}
	out := &nftTable{}
	objs, err := c.GetNamedObjects(t)
	if err != nil {
		return nil, fmt.Errorf("nft: list objects: %w", err)
	}
	for _, o := range objs {
		if no, ok := o.(*nftables.NamedObj); ok && no.Type == nftables.ObjTypeCounter {
			out.Counters = append(out.Counters, no.Name)
		}
	}
	sets, err := n.readSets(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]*nftSet{}
	for _, s := range sets {
		byName[s.Name] = s
		if s.Flags&nftSetAnonymous == 0 {
			out.Sets = append(out.Sets, s)
		}
	}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("nft: list chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table == nil || ch.Table.Name != NFTTable {
			continue
		}
		mc := &nftChain{Name: ch.Name}
		if ch.Hooknum != nil {
			mc.Base = &nftBase{Type: string(ch.Type), Hook: uint32(*ch.Hooknum), Policy: nfAccept}
			if ch.Priority != nil {
				mc.Base.Prio = int32(*ch.Priority)
			}
			if ch.Policy != nil {
				mc.Base.Policy = uint32(*ch.Policy)
			}
		}
		rules, err := c.GetRules(t, &nftables.Chain{Name: ch.Name, Table: t})
		if err != nil {
			return nil, fmt.Errorf("nft: list rules of %s: %w", ch.Name, err)
		}
		for _, r := range rules {
			mr := nftRule{}
			for _, e := range r.Exprs {
				mr.Exprs = append(mr.Exprs, exprFromLib(e, byName))
			}
			mc.Rules = append(mc.Rules, mr)
		}
		out.Chains = append(out.Chains, mc)
	}
	return out, nil
}

// readSets dumps every set of the table (anonymous ones included) with its
// elements.
func (n *nftNetlink) readSets(ctx context.Context) ([]*nftSet, error) {
	fd, err := ctSocket(ctx)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	buf := make([]byte, 1<<16)
	var w nlBuf
	seq := n.seq.Add(1)
	w.start(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETSET, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq, unix.NFPROTO_INET)
	w.attr(nftaSetTable, []byte(NFTTable+"\x00"))
	var sets []*nftSet
	var perr error
	err = transact(fd, w.finish(), seq, buf, true, func(body []byte) {
		if len(body) < nfgenHdrLen {
			return
		}
		s := &nftSet{}
		table := ""
		for typ, val, _, rest, ok := nlaNext(body[nfgenHdrLen:]); ok; typ, val, _, rest, ok = nlaNext(rest) {
			switch typ {
			case nftaSetTable:
				table = cstr(val)
			case nftaSetName:
				s.Name = cstr(val)
			case nftaSetFlags:
				s.Flags = u32be(val)
			case nftaSetKeyType:
				s.KeyType = u32be(val)
			case nftaSetKeyLen:
				s.KeyLen = u32be(val)
			case nftaSetDataType:
				s.Verdict = u32be(val) == nftDataVerdict
			case nftaSetUserdata:
				s.userdata = append([]byte(nil), val...)
			}
		}
		if table == NFTTable && s.Name != "" {
			sets = append(sets, s)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("nft: list sets: %w", err)
	}
	for _, s := range sets {
		raw, err := n.readElems(fd, buf, s.Name)
		if err != nil {
			return nil, fmt.Errorf("nft: list elements of %s: %w", s.Name, err)
		}
		if s.interval() {
			s.Elems = elemsFromRaw(raw)
		} else {
			for _, r := range raw {
				s.Elems = append(s.Elems, nftElem{Key: r.Key, Verdict: r.Verdict})
			}
			s.normalizeElems()
		}
	}
	return sets, perr
}

func (n *nftNetlink) readElems(fd int, buf []byte, set string) ([]nftRawElem, error) {
	var w nlBuf
	seq := n.seq.Add(1)
	w.start(unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETSETELEM, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq, unix.NFPROTO_INET)
	w.attr(nftaSetElemListTable, []byte(NFTTable+"\x00"))
	w.attr(nftaSetElemListSet, []byte(set+"\x00"))
	var out []nftRawElem
	err := transact(fd, w.finish(), seq, buf, true, func(body []byte) {
		if len(body) < nfgenHdrLen {
			return
		}
		for typ, val, _, rest, ok := nlaNext(body[nfgenHdrLen:]); ok; typ, val, _, rest, ok = nlaNext(rest) {
			if typ != nftaSetElemListElements {
				continue
			}
			for et, ev, _, erest, eok := nlaNext(val); eok; et, ev, _, erest, eok = nlaNext(erest) {
				if et == nftaListElem {
					out = append(out, decodeElem(ev))
				}
			}
		}
	})
	return out, err
}

func decodeElem(b []byte) nftRawElem {
	var e nftRawElem
	for typ, val, _, rest, ok := nlaNext(b); ok; typ, val, _, rest, ok = nlaNext(rest) {
		switch typ {
		case nftaSetElemKey:
			for t, v, _, r, ok := nlaNext(val); ok; t, v, _, r, ok = nlaNext(r) {
				if t == nftaDataValue {
					e.Key = append([]byte(nil), v...)
				}
			}
		case nftaSetElemFlags:
			e.End = u32be(val)&nftSetElemIntervalEnd != 0
		case nftaSetElemData:
			for t, v, _, r, ok := nlaNext(val); ok; t, v, _, r, ok = nlaNext(r) {
				if t != nftaDataVerdict {
					continue
				}
				vd := &nftVerdict{}
				for vt, vv, _, vr, ok := nlaNext(v); ok; vt, vv, _, vr, ok = nlaNext(vr) {
					switch vt {
					case nftaVerdictCode:
						vd.Code = int32(u32be(vv))
					case nftaVerdictChain:
						vd.Chain = cstr(vv)
					}
				}
				e.Verdict = vd
			}
		}
	}
	return e
}

func cstr(b []byte) string { return strings.TrimRight(string(b), "\x00") }

func u32be(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return be.Uint32(b)
}

// exprFromLib converts a decoded library expression into the model.
// Expressions the agent never generates become "unknown", which never
// compares equal to a desired rule (the chain is then rewritten).
func exprFromLib(e expr.Any, sets map[string]*nftSet) nftExpr {
	switch x := e.(type) {
	case *expr.Meta:
		if x.SourceRegister {
			return nftExpr{Op: "metaset", Key: uint32(x.Key), Reg: x.Register}
		}
		return nftExpr{Op: "meta", Key: uint32(x.Key), Reg: x.Register}
	case *expr.Ct:
		if x.SourceRegister || x.Direction != 0 {
			return nftExpr{Op: fmt.Sprintf("unknown ct %+v", *x)}
		}
		return nftExpr{Op: "ct", Key: uint32(x.Key), Reg: x.Register}
	case *expr.Payload:
		if x.OperationType == expr.PayloadWrite {
			return nftExpr{Op: "payloadset", Key: uint32(x.Base), Off: x.Offset, Len: x.Len, Reg: x.SourceRegister,
				Num: uint32(x.CsumType), Total: x.CsumOffset, Flags: x.CsumFlags}
		}
		return nftExpr{Op: "payload", Key: uint32(x.Base), Off: x.Offset, Len: x.Len, Reg: x.DestRegister}
	case *expr.Cmp:
		return nftExpr{Op: "cmp", Key: uint32(x.Op), Reg: x.Register, Data: x.Data}
	case *expr.Bitwise:
		return nftExpr{Op: "bitwise", Reg: x.SourceRegister, Dreg: x.DestRegister, Len: x.Len, Data: x.Mask, Xor: x.Xor}
	case *expr.Lookup:
		m := nftExpr{Op: "lookup", Reg: x.SourceRegister, Invert: x.Invert, Map: x.IsDestRegSet, Dreg: x.DestRegister}
		if s, ok := sets[x.SetName]; ok && s.Flags&nftSetAnonymous != 0 {
			m.Set = s
		} else {
			m.Name = x.SetName
		}
		return m
	case *expr.Immediate:
		return nftExpr{Op: "imm", Reg: x.Register, Data: x.Data}
	case *expr.Verdict:
		return nftExpr{Op: "verdict", Verdict: &nftVerdict{Code: int32(x.Kind), Chain: x.Chain}}
	case *expr.NAT:
		var fl uint32
		for _, f := range []struct {
			on  bool
			bit uint32
		}{{x.Specified, expr.NF_NAT_RANGE_PROTO_SPECIFIED}, {x.Random, expr.NF_NAT_RANGE_PROTO_RANDOM}, {x.Persistent, expr.NF_NAT_RANGE_PERSISTENT},
			{x.FullyRandom, expr.NF_NAT_RANGE_PROTO_RANDOM_FULLY}, {x.Prefix, expr.NF_NAT_RANGE_PREFIX}} {
			if f.on {
				fl |= f.bit
			}
		}
		return nftExpr{Op: "nat", Key: uint32(x.Type), Family: x.Family, NatRegs: [4]uint32{x.RegAddrMin, x.RegAddrMax, x.RegProtoMin, x.RegProtoMax}, Flags: fl}
	case *expr.Numgen:
		return nftExpr{Op: "numgen", Key: x.Type, Reg: x.Register, Num: x.Modulus, NumgenOf: x.Offset}
	case *expr.Objref:
		return nftExpr{Op: "objref", Key: uint32(x.Type), Name: x.Name}
	case *expr.Queue:
		return nftExpr{Op: "queue", Num: uint32(x.Num), Total: uint32(x.Total), Flags: uint32(x.Flag)}
	case *expr.Notrack:
		return nftExpr{Op: "notrack"}
	case *expr.Fib:
		var res, fl uint32
		switch {
		case x.ResultOIF:
			res = 1
		case x.ResultOIFNAME:
			res = 2
		case x.ResultADDRTYPE:
			res = nftFibResultAddrType
		}
		for i, on := range []bool{x.FlagSADDR, x.FlagDADDR, x.FlagMARK, x.FlagIIF, x.FlagOIF, x.FlagPRESENT} {
			if on {
				fl |= 1 << i
			}
		}
		return nftExpr{Op: "fib", Key: res, Flags: fl, Reg: x.Register}
	}
	return nftExpr{Op: fmt.Sprintf("unknown %T %+v", e, e)}
}

// libDatatype is the library's key / data type for a model set.
func libDatatype(typ, l uint32) nftables.SetDatatype {
	dt := nftables.SetDatatype{Name: fmt.Sprintf("type%d", typ), Bytes: l}
	dt.SetNFTMagic(typ)
	return dt
}

func libSet(t *nftables.Table, s *nftSet, name string) *nftables.Set {
	ls := &nftables.Set{
		Table:     t,
		Name:      name,
		Anonymous: s.Flags&nftSetAnonymous != 0,
		Constant:  s.Flags&nftSetConstant != 0,
		Interval:  s.Flags&nftSetInterval != 0,
		IsMap:     s.Flags&nftSetMap != 0,
		KeyType:   libDatatype(s.KeyType, s.KeyLen),
	}
	if s.Verdict {
		ls.DataType = nftables.TypeVerdict
	}
	return ls
}

func libElems(raw []nftRawElem) []nftables.SetElement {
	out := make([]nftables.SetElement, len(raw))
	for i, r := range raw {
		out[i] = nftables.SetElement{Key: r.Key, IntervalEnd: r.End}
		if r.Verdict != nil {
			out[i].VerdictData = &expr.Verdict{Kind: expr.VerdictKind(r.Verdict.Code), Chain: r.Verdict.Chain}
		}
	}
	return out
}

// nft's set userdata (libnftnl NFTNL_UDATA_SET_KEYBYTEORDER) and byte orders
const (
	udataSetKeyByteOrder = 0
	byteOrderHost        = 1
	byteOrderBig         = 2
)

var errLibLayout = errors.New("nft: unexpected google/nftables Conn layout")

// queuedMessages returns the batch the library's Conn has queued so far
// (an unexported field; TestSetKeyByteOrder pins the layout).
func queuedMessages(c *nftables.Conn) (*[]netlink.Message, error) {
	v := reflect.ValueOf(c).Elem().FieldByName("messages")
	if !v.IsValid() || v.Type() != reflect.TypeOf([]netlink.Message(nil)) {
		return nil, errLibLayout
	}
	return (*[]netlink.Message)(unsafe.Pointer(v.UnsafeAddr())), nil
}

// setKeyByteOrder rewrites the key byte order in the userdata of the NEWSET
// message queued for ls (same length, changed in place).
func setKeyByteOrder(c *nftables.Conn, ls *nftables.Set, order uint32) error {
	msgs, err := queuedMessages(c)
	if err != nil {
		return err
	}
	newSet := netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET)
	for i := len(*msgs) - 1; i >= 0; i-- {
		m := (*msgs)[i]
		if m.Header.Type != newSet || len(m.Data) < nfgenHdrLen {
			continue
		}
		var name string
		var id uint32
		var ud []byte
		for typ, val, _, rest, ok := nlaNext(m.Data[nfgenHdrLen:]); ok; typ, val, _, rest, ok = nlaNext(rest) {
			switch typ {
			case nftaSetName:
				name = cstr(val)
			case unix.NFTA_SET_ID:
				id = u32be(val)
			case nftaSetUserdata:
				ud = val
			}
		}
		if name != ls.Name || id != ls.ID {
			continue
		}
		for len(ud) >= 2 {
			t, l := ud[0], int(ud[1])
			if 2+l > len(ud) {
				break
			}
			if t == udataSetKeyByteOrder && l == 4 {
				binary.NativeEndian.PutUint32(ud[2:6], order) // aliases m.Data
				return nil
			}
			ud = ud[2+l:]
		}
		return fmt.Errorf("nft: set %s: no key byte order in the queued userdata", name)
	}
	return fmt.Errorf("nft: set %s: NEWSET message not found", ls.Name)
}

func chunks(es []nftables.SetElement) [][]nftables.SetElement {
	var out [][]nftables.SetElement
	for len(es) > nftMaxElemsPerMsg {
		out = append(out, es[:nftMaxElemsPerMsg])
		es = es[nftMaxElemsPerMsg:]
	}
	return append(out, es)
}

// addSet queues the creation of s (named, or anonymous for a rule) with all
// its elements and returns the library's Set (name and transaction id).
func addSet(c *nftables.Conn, t *nftables.Table, s *nftSet, name string) (*nftables.Set, error) {
	ls := libSet(t, s, name)
	els := libElems(s.nftRawElems())
	if ls.Anonymous {
		// the kernel caps a constant set at its declared size
		ls.Size = uint32(len(els))
	}
	parts := chunks(els)
	if err := c.AddSet(ls, parts[0]); err != nil {
		return nil, err
	}
	if ls.Anonymous && s.hostOrder {
		if err := setKeyByteOrder(c, ls, byteOrderHost); err != nil {
			return nil, err
		}
	}
	if len(parts) > 1 {
		cp := *ls
		cp.Anonymous = false // same name / id: the library refuses anonymous sets here
		for _, p := range parts[1:] {
			if err := c.SetAddElements(&cp, p); err != nil {
				return nil, err
			}
		}
	}
	return ls, nil
}

func libChain(t *nftables.Table, c *nftChain) *nftables.Chain {
	lc := &nftables.Chain{Name: c.Name, Table: t}
	if c.Base != nil {
		pol := nftables.ChainPolicy(c.Base.Policy)
		lc.Type = nftables.ChainType(c.Base.Type)
		lc.Hooknum = nftables.ChainHookRef(nftables.ChainHook(c.Base.Hook))
		lc.Priority = nftables.ChainPriorityRef(nftables.ChainPriority(c.Base.Prio))
		lc.Policy = &pol
	}
	return lc
}

// exprToLib converts a model expression; anonymous sets of lookups are
// queued into the batch first.
func exprToLib(c *nftables.Conn, t *nftables.Table, e nftExpr) (expr.Any, error) {
	switch e.Op {
	case "meta":
		return &expr.Meta{Key: expr.MetaKey(e.Key), Register: e.Reg}, nil
	case "metaset":
		return &expr.Meta{Key: expr.MetaKey(e.Key), Register: e.Reg, SourceRegister: true}, nil
	case "ct":
		return &expr.Ct{Key: expr.CtKey(e.Key), Register: e.Reg}, nil
	case "payload":
		return &expr.Payload{OperationType: expr.PayloadLoad, DestRegister: e.Reg, Base: expr.PayloadBase(e.Key), Offset: e.Off, Len: e.Len}, nil
	case "payloadset":
		return &expr.Payload{OperationType: expr.PayloadWrite, SourceRegister: e.Reg, Base: expr.PayloadBase(e.Key), Offset: e.Off, Len: e.Len,
			CsumType: expr.PayloadCsumType(e.Num), CsumOffset: e.Total, CsumFlags: e.Flags}, nil
	case "cmp":
		return &expr.Cmp{Op: expr.CmpOp(e.Key), Register: e.Reg, Data: e.Data}, nil
	case "bitwise":
		return &expr.Bitwise{SourceRegister: e.Reg, DestRegister: e.Dreg, Len: e.Len, Mask: e.Data, Xor: e.Xor}, nil
	case "lookup":
		l := &expr.Lookup{SourceRegister: e.Reg, SetName: e.Name, Invert: e.Invert, IsDestRegSet: e.Map, DestRegister: e.Dreg}
		if e.Set != nil {
			ls, err := addSet(c, t, e.Set, "")
			if err != nil {
				return nil, err
			}
			l.SetName, l.SetID = ls.Name, ls.ID
		}
		return l, nil
	case "imm":
		return &expr.Immediate{Register: e.Reg, Data: e.Data}, nil
	case "verdict":
		return &expr.Verdict{Kind: expr.VerdictKind(e.Verdict.Code), Chain: e.Verdict.Chain}, nil
	case "nat":
		return &expr.NAT{Type: expr.NATType(e.Key), Family: e.Family, RegAddrMin: e.NatRegs[0], RegAddrMax: e.NatRegs[1],
			RegProtoMin: e.NatRegs[2], RegProtoMax: e.NatRegs[3],
			Specified: e.Flags&expr.NF_NAT_RANGE_PROTO_SPECIFIED != 0, Random: e.Flags&expr.NF_NAT_RANGE_PROTO_RANDOM != 0,
			Persistent: e.Flags&expr.NF_NAT_RANGE_PERSISTENT != 0, FullyRandom: e.Flags&expr.NF_NAT_RANGE_PROTO_RANDOM_FULLY != 0,
			Prefix: e.Flags&expr.NF_NAT_RANGE_PREFIX != 0}, nil
	case "numgen":
		return &expr.Numgen{Register: e.Reg, Modulus: e.Num, Type: e.Key, Offset: e.NumgenOf}, nil
	case "objref":
		return &expr.Objref{Type: int(e.Key), Name: e.Name}, nil
	case "queue":
		return &expr.Queue{Num: uint16(e.Num), Total: uint16(e.Total), Flag: expr.QueueFlag(e.Flags)}, nil
	case "notrack":
		return &expr.Notrack{}, nil
	case "fib":
		return &expr.Fib{Register: e.Reg, ResultADDRTYPE: e.Key == nftFibResultAddrType, ResultOIF: e.Key == 1, ResultOIFNAME: e.Key == 2,
			FlagSADDR: e.Flags&1 != 0, FlagDADDR: e.Flags&2 != 0, FlagMARK: e.Flags&4 != 0, FlagIIF: e.Flags&8 != 0, FlagOIF: e.Flags&16 != 0, FlagPRESENT: e.Flags&32 != 0}, nil
	}
	return nil, fmt.Errorf("nft: cannot encode expression %q", e.Op)
}

// Apply implements NFT: all operations in one batch (one transaction).
func (n *nftNetlink) Apply(_ context.Context, ops []nftOp) error {
	if len(ops) == 0 {
		return nil
	}
	c, err := nftConn()
	if err != nil {
		return err
	}
	defer c.CloseLasting()
	t := berthTable()
	for _, op := range ops {
		switch op.Kind {
		case opAddTable:
			c.AddTable(t)
		case opDelTable:
			c.DelTable(t)
		case opAddCounter:
			c.AddObj(&nftables.NamedObj{Table: t, Name: op.Name, Type: nftables.ObjTypeCounter, Obj: &expr.Counter{}})
		case opDelCounter:
			c.DeleteObject(&nftables.NamedObj{Table: t, Name: op.Name, Type: nftables.ObjTypeCounter, Obj: &expr.Counter{}})
		case opAddChain:
			c.AddChain(libChain(t, op.Chain))
		case opDelChain:
			c.DelChain(&nftables.Chain{Name: op.Name, Table: t})
		case opFlushChain:
			c.FlushChain(&nftables.Chain{Name: op.Name, Table: t})
		case opAddSet:
			if _, err := addSet(c, t, op.Set, op.Name); err != nil {
				return fmt.Errorf("nft: set %s: %w", op.Name, err)
			}
		case opDelSet:
			c.DelSet(&nftables.Set{Table: t, Name: op.Name})
		case opFlushSet:
			c.FlushSet(&nftables.Set{Table: t, Name: op.Name})
		case opAddElems:
			ls := libSet(t, op.Set, op.Name)
			for _, p := range chunks(libElems(op.Set.nftRawElems())) {
				if err := c.SetAddElements(ls, p); err != nil {
					return fmt.Errorf("nft: elements of %s: %w", op.Name, err)
				}
			}
		case opAddRule:
			r := &nftables.Rule{Table: t, Chain: &nftables.Chain{Name: op.Name, Table: t}}
			for _, e := range op.Rule.Exprs {
				le, err := exprToLib(c, t, e)
				if err != nil {
					return err
				}
				r.Exprs = append(r.Exprs, le)
			}
			c.AddRule(r)
		default:
			return fmt.Errorf("nft: unknown operation %v", op.Kind)
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("nft transaction (%d operations): %w", len(ops), err)
	}
	return nil
}

// Counters implements NFT: packets of the table's named counters (empty
// without the table).
func (n *nftNetlink) Counters(context.Context) (map[string]uint64, error) {
	c, err := nftConn()
	if err != nil {
		return nil, err
	}
	defer c.CloseLasting()
	objs, err := c.GetNamedObjects(berthTable())
	if err != nil {
		if isNFTNotFound(err) {
			return map[string]uint64{}, nil
		}
		return nil, err
	}
	m := map[string]uint64{}
	for _, o := range objs {
		if no, ok := o.(*nftables.NamedObj); ok && no.Type == nftables.ObjTypeCounter {
			if ctr, ok := no.Obj.(*expr.Counter); ok {
				m[no.Name] = ctr.Packets
			}
		}
	}
	return m, nil
}
