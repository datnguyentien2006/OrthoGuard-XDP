/*
 * Kernel verifier parity harness for the Phase 0 v2 ABI gate.
 *
 * Loads tests/v2/bpf_abi_compile_check.bpf.o into the running kernel,
 * replays every packet of a classic little-endian PCAP through
 * bpf_prog_test_run_opts, and prints one JSON line per packet with the
 * 30 features read back from out_map.
 *
 * Usage: verifier_parity_harness <capture.pcap> <gate.bpf.o>
 * Build: gcc -O2 -Wall -Wextra -Werror verifier_parity_harness.c \
 *        -o verifier_parity_harness -lbpf -lelf -lz
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>

struct og_v2_feature_vec {
	int32_t f[32];
};

struct og_v2_out_rec {
	struct og_v2_feature_vec fv;
	uint32_t dns_len;
	uint32_t dns_ent;
	uint32_t tls_sni;
	uint32_t tls_cs;
	uint32_t kind;
	uint32_t popcnt;
	uint64_t frame_len;
	uint64_t payload_len;
};

static uint32_t rd32(const uint8_t *p, int be)
{
	return be ? ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		    ((uint32_t)p[2] << 8) | p[3]
	      : ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
		    ((uint32_t)p[1] << 8) | p[0];
}

int main(int argc, char **argv)
{
	struct bpf_object *obj = NULL;
	struct bpf_program *prog = NULL;
	struct bpf_map *map = NULL;
	FILE *f = NULL;
	uint8_t gh[24];
	uint8_t rh[16];
	uint8_t *buf = NULL;
	size_t buf_cap = 0;
	int prog_fd;
	int map_fd;
	int ret = 1;

	if (argc < 3) {
		fprintf(stderr, "usage: %s <capture.pcap> <gate.bpf.o>\n",
			argv[0]);
		return 2;
	}
	f = fopen(argv[1], "rb");
	if (!f) {
		fprintf(stderr, "cannot open %s: %s\n", argv[1],
			strerror(errno));
		return 2;
	}
	if (fread(gh, 1, sizeof(gh), f) != sizeof(gh) ||
	    rd32(gh, 0) != 0xa1b2c3d4u) {
		fprintf(stderr, "harness supports classic LE-us pcap only\n");
		fclose(f);
		return 2;
	}
	obj = bpf_object__open_file(argv[2], NULL);
	if (!obj || bpf_object__load(obj) != 0) {
		fprintf(stderr, "bpf load failed\n");
		goto out;
	}
	prog = bpf_object__find_program_by_name(obj, "og_v2_abi_check");
	map = bpf_object__find_map_by_name(obj, "out_map");
	if (!prog || !map) {
		fprintf(stderr, "program or out_map missing\n");
		goto out;
	}
	prog_fd = bpf_program__fd(prog);
	map_fd = bpf_map__fd(map);
	for (;;) {
		uint32_t incl;
		struct bpf_test_run_opts opts;
		struct og_v2_out_rec rec;
		uint32_t zero = 0;
		int rc;

		if (fread(rh, 1, sizeof(rh), f) != sizeof(rh))
			break;
		incl = rd32(rh + 8, 0);
		if (incl > (1u << 20)) {
			fprintf(stderr, "bad record\n");
			goto out;
		}
		if (incl > buf_cap) {
			uint8_t *nb = realloc(buf, incl);

			if (!nb)
				goto out;
			buf = nb;
			buf_cap = incl;
		}
		if (fread(buf, 1, incl, f) != incl)
			break;
		memset(&rec, 0, sizeof(rec));
		memset(&opts, 0, sizeof(opts));
		opts.sz = sizeof(opts);
		opts.data_in = buf;
		opts.data_size_in = incl;
		opts.data_out = buf;
		opts.data_size_out = incl;
		opts.repeat = 1;
		rc = bpf_prog_test_run_opts(prog_fd, &opts);
		if (rc != 0) {
			fprintf(stderr, "test_run failed: %d\n", rc);
			goto out;
		}
		if (bpf_map_lookup_elem(map_fd, &zero, &rec) != 0) {
			fprintf(stderr, "map lookup failed\n");
			goto out;
		}
		printf("{\"kind\":%u,\"dns_len\":%u,\"dns_ent\":%u,"
		       "\"tls_sni\":%u,\"tls_cs\":%u,\"popcnt\":%u,"
		       "\"frame_len\":%llu,\"payload_len\":%llu,"
		       "\"retval\":%u,\"duration_ns\":%u,\"f\":[",
		       rec.kind, rec.dns_len, rec.dns_ent, rec.tls_sni,
		       rec.tls_cs, rec.popcnt,
		       (unsigned long long)rec.frame_len,
		       (unsigned long long)rec.payload_len,
		       opts.retval, opts.duration);
		for (uint32_t i = 0; i < 30; i++)
			printf("%s%d", i ? "," : "", rec.fv.f[i]);
		printf("]}\n");
	}
	ret = 0;
out:
	free(buf);
	if (obj)
		bpf_object__close(obj);
	fclose(f);
	return ret;
}
