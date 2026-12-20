/* SPDX-License-Identifier: GPL-2.0 */
/* Dual-compile gate: common/og_model_v2_abi.h under clang -target bpf. */
#include <linux/bpf.h>
#include "og_model_v2_abi.h"

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

const struct og_model_file_header og_model_hdr SEC(".rodata") = {
	OG_MODEL_MAGIC, OG_MODEL_KIND_GBDT, 0, OG_SCORE_SHIFT
};

SEC("xdp")
int og_model_abi_check(struct xdp_md *ctx)
{
	unsigned int v = og_v2_ilog2_q4(123456);

	(void)ctx;
	return (int)(og_model_hdr.kind == OG_MODEL_KIND_MLP ? 1 : 2)
	       + (int)(v & 1u);
}

char _license[] SEC("license") = "GPL";
