// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP Phase 7B v2 TC egress reply accounting program:
 * single-host victim egress (server -> client direction).
 *
 * Attached as a TC ingress/egress hook on the victim host's own
 * interface (primary/loader wiring, A4), this program sees the
 * replies the protected server sends back to clients. For every
 * IPv4/IPv6 TCP/UDP reply it folds the packet into
 * egress_reply_map under the REVERSED canonical key (packet
 * src/dst swapped so the key is always client -> server), so
 * tier1 (orthoguard_tier1.bpf.c, XDP ingress on the same host)
 * can derive window server packet/byte counts, the asymmetry
 * ratio and the handshake RTT. It always returns TC_ACT_OK: it
 * accounts, it never filters.
 *
 * Parsing: Ethernet + up to 2 VLAN tags (0x8100/0x88A8, counted
 * once per tagged packet in vlan_pkts), then IPv4 (IHL validated)
 * or IPv6 (fixed 40-byte header; next_header must be TCP/UDP,
 * anything else passes through untouched). Only TCP/UDP replies
 * are accounted; everything else is TC_ACT_OK. Every step is
 * bounds-checked against data_end; VLAN handling uses constant
 * offsets only.
 *
 * Atomicity: egress_reply_map is a non-per-CPU LRU_HASH, so
 * __sync_fetch_and_add on the srv_pkts/srv_bytes value fields is
 * the lock-free update form (the same pattern admission_cms
 * uses herein). If a future verifier rejects atomics on HASH
 * value pointers, fall back to plain (*rep).field++ / += stores
 * (losing only cross-CPU exactness, not safety); see the note at
 * the update site. first_reply_ns is set check-then-store, so a
 * two-reply race can latch either timestamp (best-effort, noted
 * in the return report).
 *
 * Honesty notes (project-memory Rules 3 and 9): a TC program on
 * the victim host observes true egress on that host, unlike the
 * pre-v2 LAN-middlebox tap. In this repository it is exercised
 * under WSL2 / veth / NetNS in generic modes; any number produced
 * there must be labeled as such.
 *
 * og_config_map / og_metrics_map are defined identically (name,
 * type, size, key, value) to tier1 so og_loader pinning shares
 * one instance between the XDP and TC programs. This program
 * reads metrics but never writes config.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "og_common.h"

#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

#define OG_ETH_P_IP 0x0800
#define OG_ETH_P_IPV6 0x86dd
#define OG_ETH_P_8021Q 0x8100
#define OG_ETH_P_8021AD 0x88a8
#define OG_IPPROTO_TCP 6
#define OG_IPPROTO_UDP 17

#define OG_TCP_SYN 0x02
#define OG_TCP_ACK 0x10

struct eth_hdr {
	__u8 dst[6];
	__u8 src[6];
	__be16 proto;
} __attribute__((packed));

struct ipv4_hdr {
	__u8 version_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__be16 check;
	__be32 saddr;
	__be32 daddr;
} __attribute__((packed));

struct ipv6_hdr {
	__u8 ver_tc_flow[4];
	__be16 payload_len;
	__u8 next_header;
	__u8 hop_limit;
	__be32 saddr[4];
	__be32 daddr[4];
} __attribute__((packed));

struct tcp_hdr {
	__be16 source;
	__be16 dest;
	__be32 seq;
	__be32 ack_seq;
	__u8 doff_res;
	__u8 flags;
	__be16 window;
	__be16 check;
	__be16 urg_ptr;
} __attribute__((packed));

struct udp_hdr {
	__be16 source;
	__be16 dest;
	__be16 len;
	__be16 check;
} __attribute__((packed));

/* Shared with tier1, identical definitions (loader pinning). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_rt_config);
} og_config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_metrics);
} og_metrics_map SEC(".maps");

/* v2 egress reply accounting, keyed by canonical client->server
 * og_flow_key. Non-per-CPU so fetch-and-add works (see header). */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OG_EGRESS_REPLY_MAX);
	__type(key, struct og_flow_key);
	__type(value, struct og_egress_reply);
} egress_reply_map SEC(".maps");

char _license[] SEC("license") = "GPL";

/* File-scope zero reply state for NO_EXIST insertion by copy, so
 * the entry is never built on the stack. Omitted only if a
 * verifier rejects .bss value pointers (fallback: a stack struct
 * zeroed field by field, as in the pre-v2 programs). */
static struct og_egress_reply og_zero_egress_reply;

SEC("tc")
int orthoguard_egress_tc(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	__u32 zero = 0;
	struct og_metrics *met = bpf_map_lookup_elem(&og_metrics_map, &zero);
	__u32 ihl = 0;
	__u32 l2_len = (__u32)sizeof(struct eth_hdr);
	__u8 ip_proto = 0;
	__u8 is_v6 = 0;
	__u32 pkt_saddr_words[4];
	__u32 pkt_daddr_words[4];
	__u32 ip_len = 0;
	__be16 src_port = 0;
	__be16 dst_port = 0;
	__u8 tcp_flags = 0;
	struct og_flow_key key;
	struct og_egress_reply *rep;
	__u64 now_ns;
	int wi;

	for (wi = 0; wi < 4; wi++) {
		pkt_saddr_words[wi] = 0;
		pkt_daddr_words[wi] = 0;
	}

	/* Ethernet + up to 2 VLAN tags, constant offsets only (same
	 * discipline as tier1): tag1 next etherType at 16, L3 at 18;
	 * tag2 etherType at 20, L3 at 22. More than 2 tags, any
	 * truncation, or a non-IP etherType passes untouched. */
	if ((void *)data + sizeof(struct eth_hdr) > data_end)
		return TC_ACT_OK;
	{
		__be16 ethertype = ((struct eth_hdr *)data)->proto;

		if (ethertype == bpf_htons(OG_ETH_P_8021Q) ||
		    ethertype == bpf_htons(OG_ETH_P_8021AD)) {
			if (met)
				met->vlan_pkts++;
			if ((void *)data + 18 > data_end)
				return TC_ACT_OK;
			ethertype = *(__be16 *)((void *)data + 16);
			l2_len = 18;
			if (ethertype == bpf_htons(OG_ETH_P_8021Q) ||
			    ethertype == bpf_htons(OG_ETH_P_8021AD)) {
				if ((void *)data + 22 > data_end)
					return TC_ACT_OK;
				ethertype = *(__be16 *)((void *)data + 20);
				l2_len = 22;
				if (ethertype ==
						bpf_htons(OG_ETH_P_8021Q) ||
				    ethertype ==
						bpf_htons(OG_ETH_P_8021AD))
					return TC_ACT_OK;
			}
		}

		if (ethertype == bpf_htons(OG_ETH_P_IP)) {
			struct ipv4_hdr *iph;

			if ((void *)data + l2_len +
			    sizeof(struct ipv4_hdr) > data_end)
				return TC_ACT_OK;
			iph = (struct ipv4_hdr *)((void *)data + l2_len);

			ihl = (__u32)(iph->version_ihl & 0x0f) * 4;
			if (ihl < (unsigned int)sizeof(struct ipv4_hdr) ||
			    ihl > 60U || (void *)iph + ihl > data_end)
				return TC_ACT_OK;

			ip_proto = iph->protocol;
			pkt_saddr_words[0] = (__u32)iph->saddr;
			pkt_daddr_words[0] = (__u32)iph->daddr;
			ip_len = (__u32)bpf_ntohs(iph->tot_len);
		} else if (ethertype == bpf_htons(OG_ETH_P_IPV6)) {
			struct ipv6_hdr *iph6;

			if ((void *)data + l2_len +
			    sizeof(struct ipv6_hdr) > data_end)
				return TC_ACT_OK;
			iph6 = (struct ipv6_hdr *)((void *)data + l2_len);
			ihl = sizeof(struct ipv6_hdr);
			is_v6 = 1;

			if (iph6->next_header != OG_IPPROTO_TCP &&
			    iph6->next_header != OG_IPPROTO_UDP)
				return TC_ACT_OK;
			ip_proto = iph6->next_header;
			for (wi = 0; wi < 4; wi++) {
				pkt_saddr_words[wi] =
					(__u32)iph6->saddr[wi];
				pkt_daddr_words[wi] =
					(__u32)iph6->daddr[wi];
			}
			ip_len = (__u32)bpf_ntohs(iph6->payload_len) + 40;
		} else {
			return TC_ACT_OK;
		}
	}

	/* L4: TCP/UDP only; ports kept as-on-wire for the key. */
	if (ip_proto == OG_IPPROTO_TCP) {
		void *l4 = (void *)data + l2_len + ihl;

		if ((void *)l4 + sizeof(struct tcp_hdr) > data_end)
			return TC_ACT_OK;
		{
			struct tcp_hdr *tcp = (struct tcp_hdr *)l4;

			if ((__u32)(tcp->doff_res >> 4) < 5)
				return TC_ACT_OK;
			src_port = tcp->source;
			dst_port = tcp->dest;
			tcp_flags = tcp->flags;
		}
	} else if (ip_proto == OG_IPPROTO_UDP) {
		void *l4 = (void *)data + l2_len + ihl;

		if ((void *)l4 + sizeof(struct udp_hdr) > data_end)
			return TC_ACT_OK;
		{
			struct udp_hdr *udp = (struct udp_hdr *)l4;

			src_port = udp->source;
			dst_port = udp->dest;
		}
	} else {
		return TC_ACT_OK;
	}

	/* Canonical key REVERSED vs the packet: this reply's dst is
	 * the client, its src is the server. */
	key.family = is_v6 ? OG_AF_INET6 : OG_AF_INET;
	key.proto = ip_proto;
	key.src_port = dst_port;
	key.dst_port = src_port;
	key.pad = 0;
	for (wi = 0; wi < 4; wi++) {
		key.src_ip[wi] = pkt_daddr_words[wi];
		key.dst_ip[wi] = pkt_saddr_words[wi];
	}

	rep = bpf_map_lookup_elem(&egress_reply_map, &key);
	if (!rep) {
		bpf_map_update_elem(&egress_reply_map, &key,
				    &og_zero_egress_reply, BPF_NOEXIST);
		rep = bpf_map_lookup_elem(&egress_reply_map, &key);
		if (!rep)
			return TC_ACT_OK;
	}

	now_ns = bpf_ktime_get_ns();
	/* Lock-free counter updates on the HASH value pointer.
	 * Fallback if a verifier rejects atomics here: plain
	 * rep->srv_pkts++ / rep->srv_bytes += ip_len stores. */
	__sync_fetch_and_add(&rep->srv_pkts, 1);
	__sync_fetch_and_add(&rep->srv_bytes, (__u64)ip_len);
	if (rep->first_reply_ns == 0)
		rep->first_reply_ns = now_ns;
	rep->last_reply_ns = now_ns;
	if ((tcp_flags & OG_TCP_SYN) && (tcp_flags & OG_TCP_ACK))
		rep->syn_ack_seen = 1;

	if (met)
		met->egress_reply_updates++;
	return TC_ACT_OK;
}