// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// berth divert (proof of concept, see docs/cilium-ebpf.md).
//
// tcx egress program for the node's uplink device(s), attached at the HEAD of
// the tcx chain, i.e. before Cilium's cil_to_netdev. With Cilium's eBPF host
// routing, a pod's packet goes bpf_lxc -> bpf_redirect_neigh -> uplink egress
// and never traverses netfilter, so berth's nft SNAT never sees it. This
// program takes the packets of selected pods to NAT destinations out of that
// path and redirects them to the INGRESS of a helper device (a dummy without
// addresses). From there they take the normal forwarding path through
// netfilter (guard chain, nft SNAT from the node's port block, conntrack) and
// come back to the uplink egress with src = egress IP, where this program
// lets them through to Cilium unchanged.
//
// Maps (fed by the loader / agent):
//   cfg      [0] = {helper ifindex, helper MAC, divert mark}
//   pods4/6  pod IP -> pod group (pods selected by the same set of egresses)
//   dst4/6   LPM {group, daddr} -> action (the group's flattened destinations;
//            decides the divert and the fail-closed check of the second pass)
//   stats    per-CPU counters
//
// Fail-closed rules (actions with ACT_FAILCLOSED):
//   * a packet that already went through the stack (mark == divert mark) and
//     still has a selected pod's source for a NAT destination was not SNATed:
//     drop it instead of letting Cilium masquerade it to the node IP;
//   * no helper device configured: drop.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef TCX_NEXT
#define TCX_NEXT -1
#endif
#ifndef TCX_PASS
#define TCX_PASS 0
#endif
#ifndef TCX_DROP
#define TCX_DROP 2
#endif

#define ACT_DIVERT 0x1     /* destination is NATed: divert into the stack */
#define ACT_FAILCLOSED 0x2 /* never let it leave un-NATed (onUnavailable Drop/Hold) */

struct cfg {
	__u32 helper_ifindex;
	__u32 mark;
	__u8 helper_mac[6];
	__u8 pad[2];
	/* skb->mark for packets back from the stack (second pass), handed to
	 * the next program. 0 for Cilium. Calico eBPF: 0x03000000 (Calico's
	 * "pre-approved by another BPF program" bypass mark), so Calico's uplink
	 * program neither re-tracks nor re-NATs the SNATed packet
	 * (docs/calico-ebpf.md). */
	__u32 return_mark;
};

struct lpm4 {
	__u32 prefixlen; /* 32 (group) + address bits */
	__u32 group;
	__u32 addr;
};

struct lpm6 {
	__u32 prefixlen; /* 32 (group) + address bits */
	__u32 group;
	__u8 addr[16];
};

enum {
	ST_DIVERT4,
	ST_DIVERT6,
	ST_RETURN, /* came back from the stack (mark), passed to Cilium */
	ST_LEAKDROP,
	ST_NOHELPER,
	ST_NONAT, /* selected pod, destination not NATed */
	ST_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cfg);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u32);
} pods4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, struct in6_addr);
	__type(value, __u32);
} pods6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm4);
	__type(value, __u32);
} dst4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm6);
	__type(value, __u32);
} dst6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, ST_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void count(__u32 k)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &k);
	if (v)
		(*v)++;
}

static __always_inline int divert(struct __sk_buff *skb, struct cfg *c, __u32 act, __u32 st)
{
	if (!c || !c->helper_ifindex) {
		count(ST_NOHELPER);
		return (act & ACT_FAILCLOSED) ? TCX_DROP : TCX_NEXT;
	}
	/* the helper's MAC as destination, or eth_type_trans() on the helper
	 * marks the packet PACKET_OTHERHOST and ip_rcv drops it */
	if (bpf_skb_store_bytes(skb, 0, c->helper_mac, ETH_ALEN, 0) < 0)
		return (act & ACT_FAILCLOSED) ? TCX_DROP : TCX_NEXT;
	/* drop whatever bpf_lxc left in the mark (Cilium magic / identity), and
	 * tag the packet so the second pass recognises it */
	skb->mark = c->mark;
	count(st);
	return bpf_redirect(c->helper_ifindex, BPF_F_INGRESS);
}

SEC("tc")
int berth_divert(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	__u32 zero = 0, *act;
	struct cfg *c;
	int second;

	if ((void *)(eth + 1) > end)
		return TCX_NEXT;
	c = bpf_map_lookup_elem(&cfg, &zero);
	second = c && c->mark && skb->mark == c->mark;

	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);
		struct lpm4 k = {};
		__u32 *grp;

		if ((void *)(ip + 1) > end)
			goto out;
		grp = bpf_map_lookup_elem(&pods4, &ip->saddr);
		if (!grp)
			goto out;
		k.prefixlen = 64;
		k.group = *grp;
		k.addr = ip->daddr;
		act = bpf_map_lookup_elem(&dst4, &k);
		if (second) {
			if (act && (*act & ACT_DIVERT)) {
				count(ST_LEAKDROP);
				if (*act & ACT_FAILCLOSED)
					return TCX_DROP;
			}
			goto out;
		}
		if (!act || !(*act & ACT_DIVERT)) {
			/* destination not NATed (not listed, bypassed or excluded):
			 * stays on Cilium's path */
			count(ST_NONAT);
			goto out;
		}
		return divert(skb, c, *act, ST_DIVERT4);
	}
	if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = (void *)(eth + 1);
		struct lpm6 k = {};
		__u32 *grp;

		if ((void *)(ip6 + 1) > end)
			goto out;
		grp = bpf_map_lookup_elem(&pods6, &ip6->saddr);
		if (!grp)
			goto out;
		k.prefixlen = 160;
		k.group = *grp;
		__builtin_memcpy(k.addr, &ip6->daddr, 16);
		act = bpf_map_lookup_elem(&dst6, &k);
		if (second) {
			if (act && (*act & ACT_DIVERT)) {
				count(ST_LEAKDROP);
				if (*act & ACT_FAILCLOSED)
					return TCX_DROP;
			}
			goto out;
		}
		if (!act || !(*act & ACT_DIVERT)) {
			/* destination not NATed (not listed, bypassed or excluded):
			 * stays on Cilium's path */
			count(ST_NONAT);
			goto out;
		}
		return divert(skb, c, *act, ST_DIVERT6);
	}
out:
	if (second) {
		/* back from the stack (SNATed): hand it to the CNI's program
		 * without our tag (return_mark: 0 for Cilium) */
		skb->mark = c->return_mark;
		count(ST_RETURN);
	}
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";
