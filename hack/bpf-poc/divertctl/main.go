// divertctl: proof-of-concept loader for hack/bpf-poc/bpf/divert.c.
//
// Runs INSIDE a kind node (docker exec), never on the host:
//
//	divertctl attach  -dev eth0 -helper berth-div -mark 0x5be40000   # load, pin, attach at tcx head
//	divertctl pod     -ip 10.244.1.5 -group 1 [-del]
//	divertctl dst     -group 1 -cidr 0.0.0.0/0 -act 3 [-del]       # act: 1 divert, 2 fail-closed
//	divertctl stats
//	divertctl show                                                 # tcx chain of -dev (ingress+egress)
//	divertctl detach  -dev eth0
//
// State lives under /sys/fs/bpf/berth-poc (maps + one link pin per device).
// The helper device must exist (ip link add berth-div type dummy; up).
package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:embed divert.o
var obj []byte

const pinDir = "/sys/fs/bpf/berth-poc"

var statNames = []string{"divert4", "divert6", "return", "leakdrop", "nohelper", "nonat"}

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }

func openMap(name string) *ebpf.Map {
	m, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, name), nil)
	if err != nil {
		die("open map %s: %v (attach first)", name, err)
	}
	return m
}

func main() {
	if len(os.Args) < 2 {
		die("usage: divertctl attach|pod|dst|stats|show|detach ...")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dev := fs.String("dev", "eth0", "uplink device")
	helper := fs.String("helper", "bdiv0", "helper device (dummy)")
	mark := fs.String("mark", "0x5be40000", "divert mark")
	retMark := fs.String("return-mark", "0", "skb mark for packets back from the stack (0: Cilium; 0x03000000: Calico eBPF bypass)")
	ipS := fs.String("ip", "", "pod IP")
	group := fs.Uint("group", 1, "pod group")
	cidr := fs.String("cidr", "", "destination prefix")
	act := fs.Uint("act", 3, "action bits (1 divert, 2 fail-closed)")
	del := fs.Bool("del", false, "delete")
	anchor := fs.String("anchor", "head", "head|tail (tail = after Cilium, for experiments)")
	interval := fs.Duration("interval", 500*time.Millisecond, "sync interval")
	once := fs.Bool("once", false, "sync once")
	_ = fs.Parse(os.Args[2:])

	switch os.Args[1] {
	case "attach":
		attach(*dev, *helper, *mark, *retMark, *anchor)
	case "pod":
		a := netip.MustParseAddr(*ipS)
		g := uint32(*group)
		if a.Is4() {
			k := a.As4()
			m := openMap("pods4")
			if *del {
				must(m.Delete(k[:]))
			} else {
				must(m.Put(k[:], g))
			}
		} else {
			k := a.As16()
			m := openMap("pods6")
			if *del {
				must(m.Delete(k[:]))
			} else {
				must(m.Put(k[:], g))
			}
		}
	case "dst":
		p := netip.MustParsePrefix(*cidr).Masked()
		var key bytes.Buffer
		binary.Write(&key, binary.LittleEndian, uint32(32+p.Bits()))
		binary.Write(&key, binary.LittleEndian, uint32(*group))
		key.Write(p.Addr().AsSlice())
		name := "dst4"
		if p.Addr().Is6() {
			name = "dst6"
		}
		m := openMap(name)
		if *del {
			must(m.Delete(key.Bytes()))
		} else {
			must(m.Put(key.Bytes(), uint32(*act)))
		}
	case "sync":
		syncLoop(*interval, *once)
	case "stats":
		m := openMap("stats")
		for i, n := range statNames {
			var vals []uint64
			must(m.Lookup(uint32(i), &vals))
			var s uint64
			for _, v := range vals {
				s += v
			}
			fmt.Printf("%-9s %d\n", n, s)
		}
	case "show":
		ifc, err := net.InterfaceByName(*dev)
		must(err)
		for _, at := range []ebpf.AttachType{ebpf.AttachTCXIngress, ebpf.AttachTCXEgress, ebpf.AttachNetkitPrimary, ebpf.AttachNetkitPeer} {
			r, err := link.QueryPrograms(link.QueryOptions{Target: ifc.Index, Attach: at})
			if err != nil {
				fmt.Printf("%v: %v\n", at, err)
				continue
			}
			fmt.Printf("%s %v (revision %d):\n", *dev, at, r.Revision)
			for i, p := range r.Programs {
				name := "?"
				if pr, err := ebpf.NewProgramFromID(p.ID); err == nil {
					if info, err := pr.Info(); err == nil {
						name = info.Name
					}
					pr.Close()
				}
				lid, _ := p.LinkID()
				fmt.Printf("  %d. prog id %d %s link %d\n", i+1, p.ID, name, lid)
			}
		}
	case "detach":
		pin := filepath.Join(pinDir, "link_"+*dev)
		l, err := link.LoadPinnedLink(pin, nil)
		must(err)
		must(l.Unpin())
		must(l.Close())
		fmt.Println("detached", *dev)
	default:
		die("unknown command %s", os.Args[1])
	}
}

func must(err error) {
	if err != nil {
		die("%v", err)
	}
}

func attach(dev, helper, markS, retMarkS, anchor string) {
	up, err := net.InterfaceByName(dev)
	must(err)
	hl, err := net.InterfaceByName(helper)
	must(err)
	mk, err := strconv.ParseUint(markS, 0, 32)
	must(err)
	rmk, err := strconv.ParseUint(retMarkS, 0, 32)
	must(err)
	must(os.MkdirAll(pinDir, 0o700))

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	must(err)
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinByName
	}
	var objs struct {
		Prog *ebpf.Program `ebpf:"berth_divert"`
		Cfg  *ebpf.Map     `ebpf:"cfg"`
	}
	must(spec.LoadAndAssign(&objs, &ebpf.CollectionOptions{Maps: ebpf.MapOptions{PinPath: pinDir}}))

	var c bytes.Buffer
	binary.Write(&c, binary.LittleEndian, uint32(hl.Index))
	binary.Write(&c, binary.LittleEndian, uint32(mk))
	c.Write(hl.HardwareAddr)
	c.Write([]byte{0, 0})
	binary.Write(&c, binary.LittleEndian, uint32(rmk))
	must(objs.Cfg.Put(uint32(0), c.Bytes()))

	pin := filepath.Join(pinDir, "link_"+dev)
	if l, err := link.LoadPinnedLink(pin, nil); err == nil {
		// keep the position: update the program in place
		must(l.Update(objs.Prog))
		fmt.Println("updated existing link on", dev)
		return
	}
	a := link.Head()
	if anchor == "tail" {
		a = link.Tail()
	}
	l, err := link.AttachTCX(link.TCXOptions{Program: objs.Prog, Attach: ebpf.AttachTCXEgress, Interface: up.Index, Anchor: a})
	must(err)
	must(l.Pin(pin))
	fmt.Printf("attached berth_divert to %s tcx egress (%s), helper %s ifindex %d mac %s, mark %#x, return mark %#x\n", dev, anchor, helper, hl.Index, hl.HardwareAddr, mk, rmk)
}
