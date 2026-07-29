CC=gcc


CFLAGS=\
-O3 \
-march=native \
-Iinclude \
-D_GNU_SOURCE



SRC= \
src/sm4.c \
src/sm4_ctr4.c \
src/ghash4.c \
src/sm4_gcm_fast.c \
src/sm4_xts_fast.c \
test/sm4_mode_benchmark.c



all:

	gcc $(CFLAGS) $(SRC) -o sm4_bench


clean:

	rm sm4_bench
