/*
 * Phase 0 v2 dual-compile gate: includes the shared ABI/feature headers and
 * calls every inline parser/updater exactly as a kernel XDP program would.
 * Compile: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -D__BPF__ \
 *          -Wall -Wextra -Werror -I/usr/include/x86_64-linux-gnu -c ...
 */
#include <linux/bpf.h>
#include "../../common/og_abi_v2.h"
#include "../../common/og_features_v2.h"

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

SEC("xdp")
int og_v2_abi_check(struct xdp_md *ctx)
{
	const og_u8 *p = (const og_u8 *)(long)ctx->data;
	const og_u8 *end = (const og_u8 *)(long)ctx->data_end;
	struct og_v2_tls_meta tm = {0};
	struct og_v2_dns_meta dm = {0};
	struct og_v2_flow_state st = {0};
	struct og_v2_feature_vec fv;
	og_u32 pc;
	og_u32 i;

	if (p + 14 > end)
		return XDP_PASS;
	(void)og_v2_parse_tls_ch(p, end, &tm);
	(void)og_v2_parse_dns_qname(p, end, 53, 17, &dm);
	dm.entropy_x100 = (og_u16)og_v2_dns_entropy_x100(p, 8);
	pc = og_v2_swar_popcount64(0xF0F0F0F0F0F0F0F0ULL);
	og_v2_update_flow_window(&st, 64, 32, 1000, 0x10);
	og_v2_update_server(&st, 10);
	og_v2_extract_features(&st, 1, 1, &fv);
	for (i = 0; i < OG_V2_FEAT_PAD; i++) {
		if (fv.f[i] < 0)
			return XDP_DROP;
	}
	if (tm.sni_len > 60000 || dm.qname_len > 60000 || pc > 64)
		return XDP_DROP;
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
