/*
 * Phase 0 v2 dual-compile + kernel verifier gate.
 *
 * One XDP program exercising the FULL 30-feature ABI v2 contract:
 * TLS ClientHello parser, DNS QNAME/entropy driver (bpf_loop over the
 * shared step functions), sliding-window EWMA update, server-side
 * update, cross-flow SWAR popcount and 30-feature materialization.
 *
 * The DNS context lives in a per-CPU array scratchpad (same pattern as
 * v1 tier2_scratchpad) to keep the BPF stack well under 512 bytes; the
 * feature record is published through out_map for the parity harness.
 *
 * Compile: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -D__BPF__ \
 *          -Wall -Wextra -Werror -I/usr/include/x86_64-linux-gnu -c ...
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "og_abi_v2.h"
#include "og_features_v2.h"

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

struct og_v2_out_rec {
	struct og_v2_feature_vec fv;
	og_u32 dns_len;
	og_u32 dns_ent;
	og_u32 tls_sni;
	og_u32 tls_cs;
	og_u32 kind; /* 1 = DNS, 2 = TLS CH, 3 = TCP data */
	og_u32 popcnt;
	og_u64 frame_len;
	og_u64 payload_len;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct og_v2_out_rec);
} out_map SEC(".maps");

SEC("xdp")
int og_v2_abi_check(struct xdp_md *ctx)
{
	const og_u8 *p = (const og_u8 *)(long)ctx->data;
	const og_u8 *end = (const og_u8 *)(long)ctx->data_end;
	og_u32 zero = 0;
	struct og_v2_out_rec *out;
	struct og_v2_tls_meta tm = {0};
	struct og_v2_feature_vec fv;
	og_s32 dns_len = 0;
	og_s32 dns_ent = 0;
	og_u32 ihl;
	og_u32 l3;
	og_u32 l4off;
	og_u32 doff;
	og_u32 copy_len;
	og_u64 pkt_len;
	og_u64 payload_len;
	og_u8 proto;
	og_u8 flags = 0;
	og_u16 dport;

	if (p + 14 > end)
		return XDP_PASS;
	if (p[12] != 0x08 || p[13] != 0x00) /* IPv4 only in this gate */
		return XDP_PASS;
	if (p + 34 > end)
		return XDP_PASS;
	ihl = ((og_u32)p[14] & 0x0Fu) * 4u;
	if (ihl < 20u)
		return XDP_PASS;
	l3 = 14u + ihl;
	if (p + l3 > end)
		return XDP_PASS;
	proto = p[23];
	if (proto == 6) {
		if (p + l3 + 20 > end)
			return XDP_PASS;
		dport = ((og_u16)p[l3 + 2] << 8) | (og_u16)p[l3 + 3];
		doff = ((og_u32)p[l3 + 12] >> 4) * 4u;
		if (doff < 20u)
			return XDP_PASS;
		l4off = l3 + doff;
		flags = p[l3 + 13];
	} else if (proto == 17) {
		if (p + l3 + 8 > end)
			return XDP_PASS;
		dport = ((og_u16)p[l3 + 2] << 8) | (og_u16)p[l3 + 3];
		l4off = l3 + 8u;
	} else {
		return XDP_PASS;
	}
	pkt_len = (og_u64)(end - p);
	if ((og_u64)l4off > pkt_len)
		return XDP_PASS;
	payload_len = pkt_len - (og_u64)l4off;

	/* DNS phase: ctx lives only here so its stack slots are reused. */
	if (proto == 17 && dport == 53) {
		const og_u8 *q = p + l4off;

		if (q + 12 <= end && (q[2] & 0x80u) == 0 &&
		    !(q[4] == 0 && q[5] == 0)) {
			struct og_v2_dns_ctx c;

			og_v2_dns_ctx_init(&c);
			copy_len = payload_len - 12u >
					   (og_u64)OG_V2_DNS_MAX_INSPECT
					   ? (og_u32)OG_V2_DNS_MAX_INSPECT
					   : (og_u32)(payload_len - 12u);
			if (copy_len >= 1u) {
				long rc = bpf_xdp_load_bytes(ctx, l4off + 12u,
							    c.qbuf,
							    copy_len);

				if (rc == 0)
					c.qlen = copy_len;
			}
			og_v2_dns_parse_and_entropy(&c, &dns_len,
						   &dns_ent);
		}
	}
	if (proto == 6 && payload_len > 0)
		(void)og_v2_parse_tls_ch(p + l4off, end, &tm);

	/* Flow phase: 240-byte state + 128-byte vector (max live ~368 B). */
	{
		struct og_v2_flow_state st = {0};
		og_u64 frame_len = pkt_len;
		og_u64 plen = payload_len;

		st.early_len[0] = plen > 65535u ? 65535u : (og_u32)plen;
		st.tls_sni_len = (og_u16)tm.sni_len;
		st.tls_cipher_cnt = (og_u16)tm.cipher_cnt;
		if (proto == 17 && dport == 53) {
			st.dns_qname_len = (og_u16)dns_len;
			st.dns_entropy_x100 = (og_u16)dns_ent;
		}
		og_v2_update_flow_window(&st, frame_len, plen, 1000, flags);
		og_v2_extract_features(&st, 1, 1, &fv);
		/* Exercised after extraction so the verified function
		 * cannot perturb the compared feature vector. */
		og_v2_update_server(&st, 0);
	}

	out = bpf_map_lookup_elem(&out_map, &zero);
	if (out) {
		for (og_u32 j = 0; j < OG_V2_FEAT_PAD; j++)
			out->fv.f[j] = fv.f[j];
		out->dns_len = (og_u32)dns_len;
		out->dns_ent = (og_u32)dns_ent;
		out->tls_sni = (og_u32)tm.sni_len;
		out->tls_cs = (og_u32)tm.cipher_cnt;
		out->kind = proto == 17 ? 1u : (dport == 8443u ? 2u : 3u);
		out->popcnt = og_v2_swar_popcount64(0xF0F0F0F0F0F0F0F0ULL);
		out->frame_len = pkt_len;
		out->payload_len = payload_len;
	}
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
