// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright The berth Authors.
//
// berth_divert: tcx egress program for the node's uplink device(s), loaded by
// the berth agent with --bpf-divert=on (internal/divert, docs/cilium-ebpf.md).
//
// The agent attaches it at the HEAD of the device's tcx egress chain, i.e.
// before the CNI's own program (Cilium: cil_to_netdev). With eBPF host
// routing (Cilium's default with kube-proxy replacement, and every netkit
// setup), a pod's packet goes bpf_lxc -> bpf_redirect_neigh -> uplink egress
// and never traverses netfilter, so berth's nftables SNAT never sees it.
//
// First pass: if the source is a selected pod and the destination is one the
// pod's egresses translate (or guard), the packet gets the divert mark, the
// helper device's MAC as destination and is redirected to the INGRESS of
// the helper (a dummy device without addresses, "berth-div"). From there it
// takes the normal forwarding path through netfilter (berth's guard chain,
// SNAT from the node's port block, conntrack) and comes back to this hook
// with the divert mark and, normally, the egress IP as source.
//
// Second pass (skb->mark is the divert mark): if the source is STILL a
// selected pod for a translated destination, netfilter did not SNAT it; for a
// fail-closed destination (onUnavailable Drop or Hold) it is dropped instead
// of being masqueraded by the CNI. Everything else gets skb->mark = the
// return mark and goes on to the next program.
//
// Maps (written by the agent from its desired state, never by this program;
// pinned under /sys/fs/bpf/berth):
//   cfg      [0] = {helper ifindex, divert mark, helper MAC, return mark}
//   pods4/6  pod IP -> pod group id (pods selected by the same set of egresses)
//   dst4/6   LPM {group id, destination} -> action bits (ACT_*)
//   groups   group key hash -> group id (agent bookkeeping only)
//   stats    per-CPU counters (ST_*)
//
// The program includes only generic UAPI headers; packet headers are declared
// here so the object builds for both byte orders without arch headers.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TCX_NEXT -1
#define TCX_PASS 0
#define TCX_DROP 2

#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD

#define ACT_DIVERT 0x1	   /* the egress translates (or guards) it: divert into the stack */
#define ACT_FAILCLOSED 0x2 /* never let it leave untranslated (onUnavailable Drop/Hold) */

struct eth {
	__u8 dst[ETH_ALEN];
	__u8 src[ETH_ALEN];
	__be16 proto;
} __attribute__((packed));

struct ip4 {
	__u8 vihl;
	__u8 tos;
	__be16 len;
	__be16 id;
	__be16 frag;
	__u8 ttl;
	__u8 proto;
	__sum16 csum;
	__be32 saddr;
	__be32 daddr;
};

struct ip6 {
	__be32 vtcfl;
	__be16 plen;
	__u8 nexthdr;
	__u8 hlim;
	__u8 saddr[16];
	__u8 daddr[16];
};

struct cfg {
	__u32 helper_ifindex; /* 0: no helper (fail-closed traffic is dropped) */
	__u32 mark;	      /* divert mark, set on the first pass */
	__u8 helper_mac[ETH_ALEN];
	__u8 pad[2];
	/* skb->mark for packets back from the stack (second pass), handed to
	 * the next program: berth's --snat-mark (0 for Cilium, Calico's
	 * "pre-approved" mark 0x03000000 for Calico eBPF). Its bits are ignored
	 * when the second pass is recognised: berth's snat_mark nft chain ORs
	 * them into the mark of SNATed packets. */
	__u32 return_mark;
};

struct lpm4 {
	__u32 prefixlen; /* 32 (group) + destination prefix length */
	__u32 group;
	__u8 addr[4];
};

struct lpm6 {
	__u32 prefixlen; /* 32 (group) + destination prefix length */
	__u32 group;
	__u8 addr[16];
};

struct group_key {
	__u8 hash[32]; /* sha256 of the group's key ("4:egress-a,egress-b") */
};

enum {
	ST_DIVERT4,   /* IPv4 packets diverted into the stack */
	ST_DIVERT6,   /* IPv6 packets diverted into the stack */
	ST_RETURN,    /* came back from the stack, passed to the next program */
	ST_LEAKDROP,  /* came back untranslated for a fail-closed destination: dropped */
	ST_NOHELPER,  /* could not be diverted (no helper device): dropped (fail-closed) */
	ST_NOTRANSL,  /* selected pod, destination not translated: passed */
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
	__type(key, __u8[16]);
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
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct group_key);
	__type(value, __u32);
} groups SEC(".maps");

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
	if (!c || !c->helper_ifindex)
		goto fail;
	/* the helper's MAC as destination, or eth_type_trans() on the helper
	 * marks the packet PACKET_OTHERHOST and ip_rcv drops it */
	if (bpf_skb_store_bytes(skb, 0, c->helper_mac, ETH_ALEN, 0) < 0)
		goto fail;
	/* drop whatever the CNI left in the mark (Cilium: magic / identity) and
	 * tag the packet so that the second pass recognises it */
	skb->mark = c->mark;
	count(st);
	return bpf_redirect(c->helper_ifindex, BPF_F_INGRESS);
fail:
	if (act & ACT_FAILCLOSED) {
		count(ST_NOHELPER);
		return TCX_DROP;
	}
	return TCX_NEXT;
}

/* verdict for a selected pod's packet with action pointer act (NULL: not
 * translated) */
static __always_inline int decide(struct __sk_buff *skb, struct cfg *c, __u32 *act, int second, __u32 st)
{
	if (second) {
		if (act && (*act & ACT_DIVERT) && (*act & ACT_FAILCLOSED)) {
			count(ST_LEAKDROP);
			return TCX_DROP;
		}
		return -2; /* returned: handled by the caller */
	}
	if (!act || !(*act & ACT_DIVERT)) {
		/* not listed, bypassed or excluded: stays on the CNI's path */
		count(ST_NOTRANSL);
		return TCX_NEXT;
	}
	return divert(skb, c, *act, st);
}

SEC("tc")
int berth_divert(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct eth *eth = data;
	__u32 zero = 0, *grp, *act;
	struct cfg *c;
	int second = 0, ret = -2;

	if ((void *)(eth + 1) > end)
		return TCX_NEXT;
	c = bpf_map_lookup_elem(&cfg, &zero);
	if (c && c->mark && (skb->mark & ~c->return_mark) == (c->mark & ~c->return_mark))
		second = 1;

	if (eth->proto == bpf_htons(ETH_P_IP)) {
		struct ip4 *ip = (void *)(eth + 1);
		struct lpm4 k = {};

		if ((void *)(ip + 1) > end)
			goto out;
		grp = bpf_map_lookup_elem(&pods4, &ip->saddr);
		if (!grp)
			goto out;
		k.prefixlen = 64;
		k.group = *grp;
		__builtin_memcpy(k.addr, &ip->daddr, 4);
		act = bpf_map_lookup_elem(&dst4, &k);
		ret = decide(skb, c, act, second, ST_DIVERT4);
	} else if (eth->proto == bpf_htons(ETH_P_IPV6)) {
		struct ip6 *ip6 = (void *)(eth + 1);
		struct lpm6 k = {};

		if ((void *)(ip6 + 1) > end)
			goto out;
		grp = bpf_map_lookup_elem(&pods6, ip6->saddr);
		if (!grp)
			goto out;
		k.prefixlen = 160;
		k.group = *grp;
		__builtin_memcpy(k.addr, ip6->daddr, 16);
		act = bpf_map_lookup_elem(&dst6, &k);
		ret = decide(skb, c, act, second, ST_DIVERT6);
	}
	if (ret != -2)
		return ret;
out:
	if (second && c) {
		/* back from the stack: hand it to the CNI's program with the
		 * return mark instead of our tag */
		skb->mark = c->return_mark;
		count(ST_RETURN);
	}
	return TCX_NEXT;
}

char _license[] SEC("license") = "Dual BSD/GPL";
