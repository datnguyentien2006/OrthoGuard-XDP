# OrthoGuard-XDP — repo-root build (Track A targets).
#
# BPF objects are compiled for the bpf target with clang; the userspace
# tools are compiled with gcc against libbpf (via pkg-config) plus
# libelf and zlib. Run `make`, `make data_plane`, or `make clean` with
# up-to-date BPF toolchain headers installed for libbpf 1.3.

CC = gcc
CC_BPF = clang
PKG_CONFIG ?= pkg-config

# Host-adaptive multiarch include dir: with -target bpf clang does not
# search e.g. /usr/include/x86_64-linux-gnu, where asm/types.h lives.
MULTIARCH_TRIPLE := $(shell $(CC) -print-multiarch 2>/dev/null)
MULTIARCH_INCLUDE := $(if $(MULTIARCH_TRIPLE),-I/usr/include/$(MULTIARCH_TRIPLE),)

BPF_CFLAGS = -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -c $(MULTIARCH_INCLUDE)
CFLAGS = -O2 -Wall -Wextra -Werror

LIBBPF_CFLAGS := $(shell $(PKG_CONFIG) --cflags libbpf 2>/dev/null)
LIBBPF_LIBS := $(shell $(PKG_CONFIG) --libs libbpf 2>/dev/null)

BPF_OBJECTS = data_plane/vanilla_xdp.bpf.o data_plane/xdp_pass_noop.bpf.o data_plane/orthoguard_tier1.bpf.o data_plane/orthoguard_tier2.bpf.o data_plane/orthoguard_egress_tc.bpf.o
USER_BINARIES = data_plane/og_loader data_plane/c_tree_eval data_plane/c_og_eval

.PHONY: all data_plane clean

all: $(BPF_OBJECTS) $(USER_BINARIES)

data_plane: $(BPF_OBJECTS) $(USER_BINARIES)

data_plane/vanilla_xdp.bpf.o: data_plane/vanilla_xdp.bpf.c data_plane/common_defs.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

data_plane/xdp_pass_noop.bpf.o: data_plane/xdp_pass_noop.bpf.c data_plane/common_defs.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

data_plane/orthoguard_tier1.bpf.o: data_plane/orthoguard_tier1.bpf.c data_plane/og_common.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

data_plane/orthoguard_tier2.bpf.o: data_plane/orthoguard_tier2.bpf.c data_plane/og_common.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

data_plane/orthoguard_egress_tc.bpf.o: data_plane/orthoguard_egress_tc.bpf.c data_plane/og_common.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

# lan_rx retained below for manual/explicit builds only: the Phase 7B
# v2 single-host design replaces the LAN middlebox tap with the TC
# egress program above, so orthoguard_lan_rx.bpf.o is intentionally
# absent from BPF_OBJECTS/all (its source is not updated to v2).
data_plane/orthoguard_lan_rx.bpf.o: data_plane/orthoguard_lan_rx.bpf.c data_plane/og_common.h
	$(CC_BPF) $(BPF_CFLAGS) $< -o $@

data_plane/og_loader: data_plane/og_loader.c data_plane/common_defs.h data_plane/og_common.h
	$(CC) $(CFLAGS) $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS) -lelf -lz

data_plane/c_tree_eval: data_plane/c_tree_eval.c data_plane/common_defs.h
	$(CC) $(CFLAGS) $< -o $@

data_plane/c_og_eval: data_plane/c_og_eval.c data_plane/og_common.h
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(BPF_OBJECTS) $(USER_BINARIES)
