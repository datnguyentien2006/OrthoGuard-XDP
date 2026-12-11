// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal pass-through XDP program: the empty-policy baseline used to
 * measure loader / attach overhead against the vanilla program.
 * Deliberately defines no maps; og_loader must attach it without
 * expecting any pinned maps to exist.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

SEC("xdp")
int xdp_pass_noop(struct xdp_md *ctx)
{
	(void)ctx;
	return XDP_PASS;
}
