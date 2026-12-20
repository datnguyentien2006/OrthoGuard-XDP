# og_eval_v2 - integer reference inference (zero deps)
CC ?= gcc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Werror -I../../common

.PHONY: all clean

all: og_eval_v2

og_eval_v2: og_eval_v2.c ../../common/og_model_v2_abi.h
	$(CC) $(CFLAGS) og_eval_v2.c -o og_eval_v2

clean:
	rm -f og_eval_v2
