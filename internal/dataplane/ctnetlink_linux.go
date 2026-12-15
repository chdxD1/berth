// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package dataplane

// A minimal ctnetlink client (NETLINK_NETFILTER, subsystem CTNETLINK) on raw
// netlink sockets: filtered dumps and deletion of single entries. Messages
// are parsed in place from one reused receive buffer, so a dump allocates
// nothing per entry; with the kernel-side filter (CTA_FILTER, Linux >= 5.8)
// only the matching entries are copied to userspace at all.
//
// The kernel filter is used only for the address families where it was
// verified to work on this kernel (probeKernelFilter): kernels before 5.8
// ignore CTA_FILTER, and Linux 7.0 inverts the IPv6 address match (it returns
// the entries whose address differs). Everything the kernel returns is
// checked against the filter again in userspace, so results never depend on
// the kernel filter.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// ctnetlink constants (include/uapi/linux/netfilter/nfnetlink_conntrack.h).
const (
	nfnlSubsysCTNetlink = 1
	ctMsgNew            = 0
	ctMsgGet            = 1
	ctMsgDelete         = 2

	ctaTupleOrig  = 1
	ctaTupleReply = 2
	ctaTimeout    = 7
	ctaID         = 12
	ctaZone       = 18
	ctaFilter     = 25

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src = 1
	ctaIPv4Dst = 2
	ctaIPv6Src = 3
	ctaIPv6Dst = 4

	ctaProtoNum      = 1
	ctaProtoSrcPort  = 2
	ctaProtoDstPort  = 3
	ctaProtoICMPID   = 4
	ctaProtoICMPType = 5
	ctaProtoICMPCode = 6
	ctaProtoICMPv6ID = 7
	ctaProtoICMPv6Ty = 8
	ctaProtoICMPv6Co = 9

	ctaFilterOrigFlags  = 1
	ctaFilterReplyFlags = 2
	ctaFilterFlagIPSrc  = 1 << 0
	ctaFilterFlagIPDst  = 1 << 1

	nlaFNested  = 1 << 15
	nlaTypeMask = 0x3fff
	nfgenHdrLen = 4
)

var ne = binary.NativeEndian

// ctNetlink is the real Conntrack.
type ctNetlink struct {
	seq atomic.Uint32
	// noKernelFilter omits CTA_FILTER (tests: behave like a kernel < 5.8)
	noKernelFilter bool

	probeOnce    sync.Once
	kernelFilter [2]bool // verified CTA_FILTER support for IPv4, IPv6
	probeErr     error
}

func newCTNetlink() Conntrack {
	c := &ctNetlink{}
	c.seq.Store(uint32(time.Now().UnixNano()))
	return c
}

func ctSocket(ctx context.Context) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, fmt.Errorf("ctnetlink socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("ctnetlink bind: %w", err)
	}
	// bound the wait for the kernel (a dump of a huge table takes a while,
	// but each recv returns within milliseconds)
	tmo := 30 * time.Second
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < tmo {
		tmo = max(time.Until(dl), time.Millisecond)
	}
	tv := unix.NsecToTimeval(tmo.Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_EXT_ACK, 1)
	return fd, nil
}

// nlBuf builds one netlink message.
type nlBuf struct{ b []byte }

func (w *nlBuf) start(typ, flags uint16, seq uint32, family uint8) {
	w.b = w.b[:0]
	w.b = ne.AppendUint32(w.b, 0) // length, set by finish
	w.b = ne.AppendUint16(w.b, typ)
	w.b = ne.AppendUint16(w.b, flags)
	w.b = ne.AppendUint32(w.b, seq)
	w.b = ne.AppendUint32(w.b, 0)
	w.b = append(w.b, family, 0 /* NFNETLINK_V0 */, 0, 0)
}

func (w *nlBuf) pad() {
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

func (w *nlBuf) attr(typ uint16, val []byte) {
	w.b = ne.AppendUint16(w.b, uint16(4+len(val)))
	w.b = ne.AppendUint16(w.b, typ)
	w.b = append(w.b, val...)
	w.pad()
}

// raw appends an attribute exactly as received (header included).
func (w *nlBuf) raw(a []byte) {
	w.b = append(w.b, a...)
	w.pad()
}

// nest opens a nested attribute; close it with end(off).
func (w *nlBuf) nest(typ uint16) int {
	off := len(w.b)
	w.b = ne.AppendUint16(w.b, 0)
	w.b = ne.AppendUint16(w.b, typ|nlaFNested)
	return off
}

func (w *nlBuf) end(off int) { ne.PutUint16(w.b[off:], uint16(len(w.b)-off)) }

func (w *nlBuf) finish() []byte {
	ne.PutUint32(w.b[0:], uint32(len(w.b)))
	return w.b
}

func ipAttrs(a netip.Addr, src bool) (uint16, []byte) {
	if a.Is4() {
		b := a.As4()
		if src {
			return ctaIPv4Src, b[:]
		}
		return ctaIPv4Dst, b[:]
	}
	b := a.As16()
	if src {
		return ctaIPv6Src, b[:]
	}
	return ctaIPv6Dst, b[:]
}

func nfFamily(fam int) uint8 {
	if fam == 6 {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

// buildDumpRequest encodes IPCTNL_MSG_CT_GET|NLM_F_DUMP for family f.Family
// with CTA_FILTER selecting f.OrigSrc / f.ReplyDst in the kernel.
func buildDumpRequest(w *nlBuf, seq uint32, f ctFilter) []byte {
	w.start(nfnlSubsysCTNetlink<<8|ctMsgGet, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, seq, nfFamily(f.Family))
	var oflags, rflags uint32
	if f.OrigSrc.IsValid() {
		oflags |= ctaFilterFlagIPSrc
		t := w.nest(ctaTupleOrig)
		ip := w.nest(ctaTupleIP)
		w.attr(ipAttrs(f.OrigSrc, true))
		w.end(ip)
		w.end(t)
	}
	if f.ReplyDst.IsValid() {
		rflags |= ctaFilterFlagIPDst
		t := w.nest(ctaTupleReply)
		ip := w.nest(ctaTupleIP)
		w.attr(ipAttrs(f.ReplyDst, false))
		w.end(ip)
		w.end(t)
	}
	if oflags|rflags != 0 {
		n := w.nest(ctaFilter)
		if oflags != 0 {
			w.attr(ctaFilterOrigFlags, ne.AppendUint32(nil, oflags))
		}
		if rflags != 0 {
			w.attr(ctaFilterReplyFlags, ne.AppendUint32(nil, rflags))
		}
		w.end(n)
	}
	return w.finish()
}

// nlaNext splits the first attribute off b.
func nlaNext(b []byte) (typ uint16, val, raw, rest []byte, ok bool) {
	if len(b) < 4 {
		return 0, nil, nil, nil, false
	}
	l := int(ne.Uint16(b[0:2]))
	if l < 4 || l > len(b) {
		return 0, nil, nil, nil, false
	}
	al := min((l+3)&^3, len(b))
	return ne.Uint16(b[2:4]) & nlaTypeMask, b[4:l], b[:l], b[al:], true
}

func parseCTAddr(v []byte) netip.Addr {
	switch len(v) {
	case 4:
		return netip.AddrFrom4([4]byte(v))
	case 16:
		return netip.AddrFrom16([16]byte(v)).Unmap()
	}
	return netip.Addr{}
}

// parseCTTuple decodes CTA_TUPLE_*: addresses, protocol and the destination
// port or ICMP(v6) id.
func parseCTTuple(b []byte) (src, dst netip.Addr, proto uint8, port uint16, hasPort bool) {
	for typ, val, _, rest, ok := nlaNext(b); ok; typ, val, _, rest, ok = nlaNext(rest) {
		switch typ {
		case ctaTupleIP:
			for t, v, _, r, ok := nlaNext(val); ok; t, v, _, r, ok = nlaNext(r) {
				switch t {
				case ctaIPv4Src, ctaIPv6Src:
					src = parseCTAddr(v)
				case ctaIPv4Dst, ctaIPv6Dst:
					dst = parseCTAddr(v)
				}
			}
		case ctaTupleProto:
			for t, v, _, r, ok := nlaNext(val); ok; t, v, _, r, ok = nlaNext(r) {
				switch t {
				case ctaProtoNum:
					if len(v) >= 1 {
						proto = v[0]
					}
				case ctaProtoDstPort, ctaProtoICMPID, ctaProtoICMPv6ID:
					if len(v) >= 2 {
						port, hasPort = binary.BigEndian.Uint16(v), true
					}
				}
			}
		}
	}
	return
}

// parseCTEntry decodes one IPCTNL_MSG_CT_NEW message body (after the
// netlink header) into fl. fl references b.
func parseCTEntry(b []byte, fl *ctFlow) bool {
	if len(b) < nfgenHdrLen {
		return false
	}
	*fl = ctFlow{Family: 4}
	if b[0] == unix.AF_INET6 {
		fl.Family = 6
	}
	for typ, val, raw, rest, ok := nlaNext(b[nfgenHdrLen:]); ok; typ, val, raw, rest, ok = nlaNext(rest) {
		switch typ {
		case ctaTupleOrig:
			fl.ref.orig = raw
			fl.OrigSrc, fl.OrigDst, fl.Proto, _, _ = parseCTTuple(val)
		case ctaTupleReply:
			var p uint8
			fl.ReplySrc, fl.ReplyDst, p, fl.ReplyPort, fl.HasPort = parseCTTuple(val)
			if fl.Proto == 0 {
				fl.Proto = p
			}
		case ctaID:
			fl.ref.id = raw
		case ctaZone:
			fl.ref.zone = raw
		}
	}
	return fl.ref.orig != nil
}

// nlRecvBuf is larger than any netlink dump skb (the kernel caps them at
// 32 KiB), so no message is ever truncated.
const nlRecvBuf = 64 << 10

// transact sends req and processes replies with sequence number seq until
// NLMSG_DONE (dumps) or the ACK / error (other requests). onMsg gets every
// ctnetlink message body.
func transact(fd int, req []byte, seq uint32, buf []byte, dump bool, onMsg func(body []byte)) error {
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("ctnetlink send: %w", err)
	}
	for {
		n, _, rflags, _, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("ctnetlink receive: %w", err)
		}
		if rflags&unix.MSG_TRUNC != 0 {
			return errors.New("ctnetlink receive: message truncated")
		}
		b := buf[:n]
		for len(b) >= unix.NLMSG_HDRLEN {
			l := int(ne.Uint32(b[0:4]))
			if l < unix.NLMSG_HDRLEN || l > len(b) {
				return errors.New("ctnetlink receive: malformed message")
			}
			typ, mseq := ne.Uint16(b[4:6]), ne.Uint32(b[8:12])
			body := b[unix.NLMSG_HDRLEN:l]
			b = b[min((l+3)&^3, len(b)):]
			if mseq != seq {
				continue
			}
			switch typ {
			case unix.NLMSG_DONE:
				if len(body) >= 4 {
					if e := int32(ne.Uint32(body[0:4])); e < 0 {
						return unix.Errno(-e)
					}
				}
				return nil
			case unix.NLMSG_ERROR:
				if len(body) < 4 {
					return errors.New("ctnetlink: short error message")
				}
				if e := int32(ne.Uint32(body[0:4])); e < 0 {
					return unix.Errno(-e)
				}
				if !dump {
					return nil // ACK
				}
			case unix.NLMSG_NOOP, unix.NLMSG_OVERRUN:
			default:
				onMsg(body)
			}
		}
	}
}

// Dump implements Conntrack.
func (c *ctNetlink) Dump(ctx context.Context, f ctFilter, fn func(fl *ctFlow)) (ctDumpStats, error) {
	var st ctDumpStats
	f.OrigSrc, f.ReplyDst = f.OrigSrc.Unmap(), f.ReplyDst.Unmap()
	fd, err := ctSocket(ctx)
	if err != nil {
		return st, err
	}
	defer unix.Close(fd)
	seq := c.seq.Add(1)
	var w nlBuf
	buf := make([]byte, nlRecvBuf)
	var fl ctFlow
	kf := f
	c.probeOnce.Do(func() { c.kernelFilter, c.probeErr = probeKernelFilter() })
	if st.Kernel = c.kernelFilter[f.Family/6] && !c.noKernelFilter; !st.Kernel {
		kf = ctFilter{Family: f.Family}
	}
	err = transact(fd, buildDumpRequest(&w, seq, kf), seq, buf, true, func(body []byte) {
		if !parseCTEntry(body, &fl) {
			return
		}
		st.Received++
		if f.match(&fl) {
			st.Matched++
			fn(&fl)
		}
	})
	if err != nil {
		return st, fmt.Errorf("conntrack dump: %w", err)
	}
	return st, nil
}

// Delete implements Conntrack: one IPCTNL_MSG_CT_DELETE per entry with its
// original tuple, zone and id (an entry that was replaced in the meantime is
// left alone). Entries that are gone already are not counted.
func (c *ctNetlink) Delete(ctx context.Context, flows []ctFlow) (int, error) {
	if len(flows) == 0 {
		return 0, nil
	}
	fd, err := ctSocket(ctx)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	buf := make([]byte, 8192)
	var w nlBuf
	n := 0
	var errs []error
	for i := range flows {
		fl := &flows[i]
		if fl.ref.orig == nil {
			continue
		}
		seq := c.seq.Add(1)
		w.start(nfnlSubsysCTNetlink<<8|ctMsgDelete, unix.NLM_F_REQUEST|unix.NLM_F_ACK, seq, nfFamily(fl.Family))
		w.raw(fl.ref.orig)
		if fl.ref.zone != nil {
			w.raw(fl.ref.zone)
		}
		if fl.ref.id != nil {
			w.raw(fl.ref.id)
		}
		err := transact(fd, w.finish(), seq, buf, false, func([]byte) {})
		switch {
		case err == nil:
			n++
		case errors.Is(err, unix.ENOENT):
		default:
			errs = append(errs, fmt.Errorf("conntrack delete %s %s -> %s: %w", protoName(fl.Proto), fl.OrigSrc, fl.OrigDst, err))
		}
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
	}
	return n, errors.Join(errs...)
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 132:
		return "sctp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	}
	return fmt.Sprintf("proto %d", p)
}

// ctEntrySpec is a conntrack entry to create (orig src:sport -> dst:dport,
// reply dst:dport, i.e. SNATed to replyDst:replyPort when that differs).
type ctEntrySpec struct {
	proto              uint8
	src, dst, replyDst netip.Addr
	sport, dport       uint16
	replyPort          uint16 // reply dst port / echo id of the reply
	zone               uint16
}

func appendTuple(w *nlBuf, typ uint16, src, dst netip.Addr, proto uint8, sport, dport uint16, icmpType uint8) {
	t := w.nest(typ)
	ip := w.nest(ctaTupleIP)
	w.attr(ipAttrs(src, true))
	w.attr(ipAttrs(dst, false))
	w.end(ip)
	p := w.nest(ctaTupleProto)
	w.attr(ctaProtoNum, []byte{proto})
	be := func(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
	switch proto {
	case 1, 58:
		idT, tyT, coT := uint16(ctaProtoICMPID), uint16(ctaProtoICMPType), uint16(ctaProtoICMPCode)
		if proto == 58 {
			idT, tyT, coT = ctaProtoICMPv6ID, ctaProtoICMPv6Ty, ctaProtoICMPv6Co
		}
		w.attr(idT, be(dport))
		w.attr(tyT, []byte{icmpType})
		w.attr(coT, []byte{0})
	default:
		w.attr(ctaProtoSrcPort, be(sport))
		w.attr(ctaProtoDstPort, be(dport))
	}
	w.end(p)
	w.end(t)
}

// encodeCTNew encodes IPCTNL_MSG_CT_NEW for e (timeout 1 h).
func encodeCTNew(w *nlBuf, seq uint32, e ctEntrySpec, flags uint16) []byte {
	fam := 4
	if e.src.Is6() {
		fam = 6
	}
	w.start(nfnlSubsysCTNetlink<<8|ctMsgNew, flags, seq, nfFamily(fam))
	var reqT, repT uint8
	switch e.proto {
	case 1:
		reqT, repT = 8, 0
	case 58:
		reqT, repT = 128, 129
	}
	appendTuple(w, ctaTupleOrig, e.src, e.dst, e.proto, e.sport, e.dport, reqT)
	if e.proto == 1 || e.proto == 58 {
		appendTuple(w, ctaTupleReply, e.dst, e.replyDst, e.proto, 0, e.replyPort, repT)
	} else {
		appendTuple(w, ctaTupleReply, e.dst, e.replyDst, e.proto, e.dport, e.replyPort, 0)
	}
	w.attr(ctaTimeout, binary.BigEndian.AppendUint32(nil, 3600))
	if e.zone != 0 {
		w.attr(ctaZone, binary.BigEndian.AppendUint16(nil, e.zone))
	}
	return w.finish()
}

// ctCreate creates the entries (200 requests per send, each acknowledged).
func ctCreate(fd int, es []ctEntrySpec) error {
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_CAP_ACK, 1)
	var w nlBuf
	buf := make([]byte, nlRecvBuf)
	var batch []byte
	for i := 0; i < len(es); {
		batch = batch[:0]
		n := 0
		for ; i < len(es) && n < 200; i, n = i+1, n+1 {
			batch = append(batch, encodeCTNew(&w, uint32(i+1), es[i], unix.NLM_F_REQUEST|unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)...)
		}
		if err := unix.Sendto(fd, batch, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return fmt.Errorf("ctnetlink send: %w", err)
		}
		for acks := 0; acks < n; {
			m, _, _, _, err := unix.Recvmsg(fd, buf, nil, 0)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return fmt.Errorf("ctnetlink receive: %w", err)
			}
			for b := buf[:m]; len(b) >= unix.NLMSG_HDRLEN; {
				l := int(ne.Uint32(b))
				if l < unix.NLMSG_HDRLEN || l > len(b) {
					return errors.New("ctnetlink receive: malformed message")
				}
				if ne.Uint16(b[4:]) == unix.NLMSG_ERROR && l >= unix.NLMSG_HDRLEN+4 {
					acks++
					if e := int32(ne.Uint32(b[unix.NLMSG_HDRLEN:])); e < 0 {
						return fmt.Errorf("conntrack create %d: %w", ne.Uint32(b[8:]), unix.Errno(-e))
					}
				}
				b = b[min((l+3)&^3, len(b)):]
			}
		}
	}
	return nil
}

// probeKernelFilter checks, per address family, that kernel-side dump
// filtering (CTA_FILTER on the original source and the reply destination)
// returns exactly the matching entries. It runs in a throwaway network
// namespace (own, empty conntrack table) with two synthetic entries per
// family, so the host's table is never touched. Any failure means "no".
func probeKernelFilter() (ok [2]bool, err error) {
	err = runInScratchNetns(func() error {
		fd, err := ctSocket(context.Background())
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		for i, fam := range []int{4, 6} {
			s1, s2, d, r1, r2 := a4("10.0.0.1"), a4("10.0.0.2"), a4("10.0.0.9"), a4("10.0.1.1"), a4("10.0.1.2")
			if fam == 6 {
				s1, s2, d, r1, r2 = a4("fd00::1"), a4("fd00::2"), a4("fd00::9"), a4("fd00:1::1"), a4("fd00:1::2")
			}
			if err := ctCreate(fd, []ctEntrySpec{
				{proto: 17, src: s1, dst: d, replyDst: r1, sport: 1000, dport: 53, replyPort: 2000},
				{proto: 17, src: s2, dst: d, replyDst: r2, sport: 1000, dport: 53, replyPort: 2001},
			}); err != nil {
				return err
			}
			good := true
			for _, tc := range []struct {
				f    ctFilter
				want netip.Addr // orig source of the only entry expected
			}{{ctFilter{Family: fam, ReplyDst: r1}, s1}, {ctFilter{Family: fam, OrigSrc: s2}, s2}, {ctFilter{Family: fam, OrigSrc: s1, ReplyDst: r1}, s1}} {
				var got []netip.Addr
				var w nlBuf
				seq := uint32(100 + i)
				var fl ctFlow
				if err := transact(fd, buildDumpRequest(&w, seq, tc.f), seq, make([]byte, nlRecvBuf), true, func(b []byte) {
					if parseCTEntry(b, &fl) {
						got = append(got, fl.OrigSrc)
					}
				}); err != nil {
					return err
				}
				if len(got) != 1 || got[0] != tc.want {
					good = false
				}
			}
			ok[i] = good
		}
		return nil
	})
	return ok, err
}

func a4(s string) netip.Addr { return netip.MustParseAddr(s) }
