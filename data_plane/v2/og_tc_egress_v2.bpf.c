// SPDX-License-Identifier: GPL-2.0
/*
 * OrthoGuard-XDP v2 TC egress companion.
 *
 * XDP only sees ingress (project-memory Rule 3). On a single-host
 * deployment the server->client replies leave through the TC egress
 * hook, so this program does the reverse 5-tuple lookup and, ONLY for a
 * genuine server->client reply, maintains the downstream half of the
 * flow record:
 *   - og_v2_update_server() so win_srv_pkts / win_srv_bytes / total_pkts
 *     (features 15/16/17 and the periodic snapshot index) stay identical
 *     to the offline extractor,
 *   - egress_pkts / egress_bytes reply counters and egress_drop for
 *     replies shot by the cached-BLOCK verdict,
 *   - the per-CPU egress counters in og_stats_map.
 * A client->server packet seen at egress (e.g. a forwarded request) is
 * ignored so it is never double counted with the XDP ingress path. A
 * flow already marked OG_VERDICT_BLOCK is shot at egress too
 * (TC_ACT_SHOT) and increments stats->egress_drop; every other packet is
 * passed (TC_ACT_OK).
 *
 * The key is canonical (endpoints sorted by og_v2_flow_key_build), so
 * building it from (dst, src) - the reverse direction - resolves to the
 * same map entry as the ingress request; the returned x_is_a then tells
 * whether the destination is endpoint a, which is compared with the
 * flow's client_is_a to identify real replies. No packet is rewritten
 * and no checksum is recomputed. last_seen_ns and the TCP handshake
 * timestamps stay owned by the XDP ingress program (the egress hook has
 * no shared deterministic clock).
 *
 * Compile (WSL2 Ubuntu-24.04, clang 18):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *         -I/usr/include/x86_64-linux-gnu -I common -I data_plane/v2 \
 *         -Wall -Wextra -Werror -c data_plane/v2/og_tc_egress_v2.bpf.c \
 *         -o /tmp/og_tc_egress_v2.bpf.o
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "og_abi_v2.h"
#include "og_features_v2.h"
#include "og_maps_v2.h"

char _license[] SEC("license") = "GPL";

#define OG_TC_ACT_OK 0
#define OG_TC_ACT_SHOT 2

SEC("tc")
int tc_og_v2_egress(struct __sk_buff *skb)
{
	const og_u8 *data = (const og_u8 *)(long)skb->data;
	const og_u8 *end = (const og_u8 *)(long)skb->data_end;
	struct og_v2_pkt_info pi;
	struct og_v2_endpoint sx;
	struct og_v2_endpoint dx;
	struct og_v2_flow_key key;
	struct og_v2_flow_rec *rec;
	struct og_v2_stats *stats;
	og_u32 zero = 0;
	og_u32 dst_is_a;

	pi.valid = 0;
	if (og_v2_parse_packet(data, end, &pi, &sx, &dx) != 0)
		return OG_TC_ACT_OK;
	og_v2_pkt_payload(data, end, &pi);
	/* skb->len is the true packet length including payload held in
	 * non-linear fragments. TCP replies at clsact egress can have their
	 * payload outside the linear area, where data_end - data covers only
	 * headers and og_v2_pkt_payload() would report payload_len 0, so
	 * cum_srv_bytes / f29 would never move for TCP server replies. */
	if ((og_u64)skb->len > (og_u64)pi.l4_off)
		pi.payload_len = (og_u64)skb->len - (og_u64)pi.l4_off;
	else
		pi.payload_len = 0;

	/* Reverse direction: dst -> src; the canonical key is unchanged
	 * and dst_is_a == client_is_a exactly for real replies. */
	dst_is_a = (og_u32)og_v2_flow_key_build(&key, &dx, &sx, pi.proto, 4);

	rec = bpf_map_lookup_elem(&og_flow_map, &key);
	if (!rec)
		return OG_TC_ACT_OK;
	if (dst_is_a != (og_u32)rec->st.client_is_a)
		return OG_TC_ACT_OK; /* not a server->client reply */

	og_v2_update_server(&rec->st, pi.payload_len);
	rec->egress_bytes += pi.payload_len;
	rec->egress_pkts++;
	stats = bpf_map_lookup_elem(&og_stats_map, &zero);
	if (stats) {
		stats->egress_pkts++;
		stats->egress_bytes += pi.payload_len;
	}

	if (rec->verdict == OG_VERDICT_BLOCK) {
		if (stats)
			stats->egress_drop++;
		return OG_TC_ACT_SHOT;
	}
	return OG_TC_ACT_OK;
}
