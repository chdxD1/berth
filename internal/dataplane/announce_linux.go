// SPDX-License-Identifier: Apache-2.0
// Copyright The berth Authors.

//go:build linux

package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// rawAnnouncer sends gratuitous ARP (IPv4) and unsolicited neighbour
// advertisements with the Override flag (IPv6) from dev's MAC, so that
// neighbours holding a cache entry for the egress IP move it to this node.
// Packets are sent a few times, asynchronously.
type rawAnnouncer struct {
	Count    int
	Interval time.Duration
}

// NewAnnouncer returns the raw-socket announcer.
func NewAnnouncer() Announcer { return rawAnnouncer{Count: 3, Interval: time.Second} }

func (a rawAnnouncer) Announce(ctx context.Context, dev string, ip netip.Addr) {
	logger := log.FromContext(ctx).WithName("announce")
	go func() {
		for i := 0; i < a.Count; i++ {
			if i > 0 {
				time.Sleep(a.Interval)
			}
			var err error
			if ip.Is4() {
				err = SendGratuitousARP(dev, ip)
			} else {
				err = SendUnsolicitedNA(dev, ip)
			}
			if err != nil {
				logger.Error(err, "announcing egress IP", "dev", dev, "ip", ip.String())
				return
			}
		}
		logger.Info("announced egress IP", "dev", dev, "ip", ip.String(), "count", a.Count)
	}()
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func sendFrame(ifi *net.Interface, proto uint16, dst net.HardwareAddr, frame []byte) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(proto)))
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index, Halen: 6}
	copy(sa.Addr[:], dst)
	return unix.Sendto(fd, frame, 0, sa)
}

// SendGratuitousARP broadcasts an ARP request with sender = target = ip and
// dev's MAC as sender hardware address.
func SendGratuitousARP(dev string, ip netip.Addr) error {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	if len(ifi.HardwareAddr) != 6 {
		return fmt.Errorf("%s has no ethernet address", dev)
	}
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	f := make([]byte, 0, 42)
	f = append(f, bcast...)
	f = append(f, ifi.HardwareAddr...)
	f = binary.BigEndian.AppendUint16(f, unix.ETH_P_ARP)
	f = binary.BigEndian.AppendUint16(f, 1)      // htype ethernet
	f = binary.BigEndian.AppendUint16(f, 0x0800) // ptype ipv4
	f = append(f, 6, 4)
	f = binary.BigEndian.AppendUint16(f, 1) // request
	ip4 := ip.As4()
	f = append(f, ifi.HardwareAddr...)
	f = append(f, ip4[:]...)
	f = append(f, 0, 0, 0, 0, 0, 0)
	f = append(f, ip4[:]...)
	return sendFrame(ifi, unix.ETH_P_ARP, bcast, f)
}

// BuildUnsolicitedNA returns the ICMPv6 neighbour advertisement (with
// checksum) for target, sent from src to ff02::1.
func BuildUnsolicitedNA(src netip.Addr, mac net.HardwareAddr, target netip.Addr) []byte {
	dst := netip.MustParseAddr("ff02::1")
	icmp := make([]byte, 0, 32)
	icmp = append(icmp, 136, 0, 0, 0)                      // type NA, code, checksum
	icmp = binary.BigEndian.AppendUint32(icmp, 0x20000000) // Override flag
	t := target.As16()
	icmp = append(icmp, t[:]...)
	icmp = append(icmp, 2, 1) // option: target link-layer address, 8 bytes
	icmp = append(icmp, mac...)
	// checksum over the IPv6 pseudo header + ICMPv6 message
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	s16, d16 := src.As16(), dst.As16()
	add(s16[:])
	add(d16[:])
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[0:], uint32(len(icmp)))
	ph[7] = 58
	add(ph[:])
	add(icmp)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(icmp[2:], ^uint16(sum))

	ip6 := make([]byte, 0, 40+len(icmp))
	ip6 = append(ip6, 0x60, 0, 0, 0)
	ip6 = binary.BigEndian.AppendUint16(ip6, uint16(len(icmp)))
	ip6 = append(ip6, 58, 255) // next header ICMPv6, hop limit 255 (required)
	ip6 = append(ip6, s16[:]...)
	ip6 = append(ip6, d16[:]...)
	return append(ip6, icmp...)
}

// SendUnsolicitedNA multicasts an unsolicited NA (Override set) for ip to all
// nodes, sourced from dev's link-local address.
func SendUnsolicitedNA(dev string, ip netip.Addr) error {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	if len(ifi.HardwareAddr) != 6 {
		return fmt.Errorf("%s has no ethernet address", dev)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return err
	}
	var src netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok && x.Is6() && x.IsLinkLocalUnicast() {
				src = x
				break
			}
		}
	}
	if !src.IsValid() {
		return fmt.Errorf("%s has no IPv6 link-local address", dev)
	}
	dstMAC := net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
	f := make([]byte, 0, 14+72)
	f = append(f, dstMAC...)
	f = append(f, ifi.HardwareAddr...)
	f = binary.BigEndian.AppendUint16(f, unix.ETH_P_IPV6)
	f = append(f, BuildUnsolicitedNA(src, ifi.HardwareAddr, ip)...)
	return sendFrame(ifi, unix.ETH_P_IPV6, dstMAC, f)
}
