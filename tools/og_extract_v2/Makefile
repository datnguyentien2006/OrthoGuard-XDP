# og_extract_v2 - zero-dependency streaming extractor (Phase 0 v2)
CC ?= gcc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -I../../common
SANFLAGS ?= -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
	-Wall -Wextra -Werror -I../../common

.PHONY: all sanitize clean

all: og-extract-v2

og-extract-v2: og_extract_v2.c ../../common/og_abi_v2.h \
		../../common/og_features_v2.h ../../common/og_abi_v2_hash.h
	$(CC) $(CFLAGS) og_extract_v2.c -o og-extract-v2

sanitize: og-extract-v2-asan

og-extract-v2-asan: og_extract_v2.c ../../common/og_abi_v2.h \
		../../common/og_features_v2.h ../../common/og_abi_v2_hash.h
	$(CC) $(SANFLAGS) og_extract_v2.c -o og-extract-v2-asan

clean:
	rm -f og-extract-v2 og-extract-v2-asan
