.RECIPEPREFIX := >

CC := gcc
ARM64_CC := aarch64-linux-gnu-gcc

CPPFLAGS := -Iinclude

COMMON_FLAGS := \
	-std=c11 \
	-Wall \
	-Wextra \
	-Wpedantic \
	-Wshadow \
	-Wconversion

REF_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-avx \
	-mno-avx2 \
	-mno-avx512f

BUILD_DIR := build

SM3_REF_OBJECT := \
	$(BUILD_DIR)/sm3_ref.o

SM3_REF_TEST_OBJECT := \
	$(BUILD_DIR)/test_sm3_ref.o

SM3_REF_TEST := \
	$(BUILD_DIR)/test_sm3_ref

.PHONY: \
	all \
	test-ref \
	inspect-ref \
	sanitize-ref \
	clean

all: test-ref

$(BUILD_DIR):
>mkdir -p $(BUILD_DIR)

$(SM3_REF_OBJECT): src/sm3_ref.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(REF_FLAGS) \
>	-c src/sm3_ref.c \
>	-o $(SM3_REF_OBJECT)

$(SM3_REF_TEST_OBJECT): tests/test_sm3_ref.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(REF_FLAGS) \
>	-c tests/test_sm3_ref.c \
>	-o $(SM3_REF_TEST_OBJECT)

$(SM3_REF_TEST): \
	$(SM3_REF_OBJECT) \
	$(SM3_REF_TEST_OBJECT)
>$(CC) \
>	$(SM3_REF_OBJECT) \
>	$(SM3_REF_TEST_OBJECT) \
>	-lcrypto \
>	-o $(SM3_REF_TEST)

test-ref: $(SM3_REF_TEST)
>./$(SM3_REF_TEST)

inspect-ref: $(SM3_REF_TEST)
>@if objdump -d -M intel $(SM3_REF_OBJECT) \
>	| grep -Eiq '\bymm[0-9]*\b|\bzmm[0-9]*\b'; then \
>	echo "[FAIL] Unexpected AVX2/AVX512 vector register in scalar SM3."; \
>	exit 1; \
>else \
>	echo "[PASS] No YMM or ZMM instructions in scalar SM3."; \
>fi

sanitize-ref:
>$(CC) $(CPPFLAGS) \
>	$(COMMON_FLAGS) \
>	-O1 \
>	-g \
>	-fno-omit-frame-pointer \
>	-fsanitize=address,undefined \
>	-fno-tree-vectorize \
>	-mno-avx \
>	-mno-avx2 \
>	-mno-avx512f \
>	src/sm3_ref.c \
>	tests/test_sm3_ref.c \
>	-lcrypto \
>	-o $(BUILD_DIR)/test_sm3_ref_sanitize
>./$(BUILD_DIR)/test_sm3_ref_sanitize

clean:
>rm -rf $(BUILD_DIR)

# ============================================================
# Architecture probe targets
# ============================================================

AVX2_PROBE := $(BUILD_DIR)/probe_avx2
AVX512_PROBE := $(BUILD_DIR)/probe_avx512
NEON_PROBE := $(BUILD_DIR)/probe_neon_arm64

.PHONY: \
	probe-avx2 \
	probe-avx512 \
	probe-neon \
	probes

$(AVX2_PROBE): tests/probe_avx2.c | $(BUILD_DIR)
>$(CC) \
>	-std=c11 \
>	-O2 \
>	-Wall \
>	-Wextra \
>	-Wpedantic \
>	-Wshadow \
>	-Wconversion \
>	-fno-inline \
>	-fno-ipa-cp \
>	-fno-ipa-cp-clone \
>	-mavx2 \
>	tests/probe_avx2.c \
>	-o $(AVX2_PROBE)

$(AVX512_PROBE): tests/probe_avx512.c | $(BUILD_DIR)
>$(CC) \
>	-std=c11 \
>	-O2 \
>	-Wall \
>	-Wextra \
>	-Wpedantic \
>	-Wshadow \
>	-Wconversion \
>	-fno-inline \
>	-fno-ipa-cp \
>	-fno-ipa-cp-clone \
>	-mavx512f \
>	tests/probe_avx512.c \
>	-o $(AVX512_PROBE)

$(NEON_PROBE): tests/probe_neon.c | $(BUILD_DIR)
>$(ARM64_CC) \
>	-std=c11 \
>	-O2 \
>	-Wall \
>	-Wextra \
>	-Wpedantic \
>	-Wshadow \
>	-Wconversion \
>	-fno-inline \
>	-march=armv8-a+simd \
>	tests/probe_neon.c \
>	-o $(NEON_PROBE)

probe-avx2: $(AVX2_PROBE)
>@if grep -qw avx2 /proc/cpuinfo; then \
>	./$(AVX2_PROBE); \
>else \
>	echo "[SKIP] Host CPU does not support AVX2."; \
>fi

probe-avx512: $(AVX512_PROBE)
>@if grep -qw avx512f /proc/cpuinfo; then \
>	./$(AVX512_PROBE); \
>else \
>	echo "[SKIP] Host CPU does not support AVX512F."; \
>fi

probe-neon: $(NEON_PROBE)
>qemu-aarch64 \
>	-L /usr/aarch64-linux-gnu \
>	./$(NEON_PROBE)

probes: \
	probe-avx2 \
	probe-avx512 \
	probe-neon


# ===== SM3 AVX2-X8 TARGETS =====

AVX2_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mavx2 \
	-mno-avx512f

SM3_AVX2_OBJECT := \
	$(BUILD_DIR)/sm3_avx2.o

SM3_AVX2_TEST_OBJECT := \
	$(BUILD_DIR)/test_sm3_avx2.o

SM3_AVX2_TEST := \
	$(BUILD_DIR)/test_sm3_avx2

.PHONY: \
	test-avx2 \
	inspect-avx2

$(SM3_AVX2_OBJECT): src/sm3_avx2.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AVX2_FLAGS) \
>	-c src/sm3_avx2.c \
>	-o $(SM3_AVX2_OBJECT)

$(SM3_AVX2_TEST_OBJECT): tests/test_sm3_avx2.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AVX2_FLAGS) \
>	-c tests/test_sm3_avx2.c \
>	-o $(SM3_AVX2_TEST_OBJECT)

$(SM3_AVX2_TEST): \
	$(SM3_REF_OBJECT) \
	$(SM3_AVX2_OBJECT) \
	$(SM3_AVX2_TEST_OBJECT)
>$(CC) \
>	$(SM3_REF_OBJECT) \
>	$(SM3_AVX2_OBJECT) \
>	$(SM3_AVX2_TEST_OBJECT) \
>	-o $(SM3_AVX2_TEST)

test-avx2: $(SM3_AVX2_TEST)
>@if grep -qw avx2 /proc/cpuinfo; then \
>	./$(SM3_AVX2_TEST); \
>else \
>	echo "[SKIP] Host CPU does not support AVX2."; \
>fi

inspect-avx2: $(SM3_AVX2_TEST)
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bymm[0-9]+\b'; then \
>	echo "[PASS] YMM registers detected in SM3 AVX2."; \
>else \
>	echo "[FAIL] No YMM register detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bvpaddd\b'; then \
>	echo "[PASS] VPADDD detected in SM3 AVX2."; \
>else \
>	echo "[FAIL] VPADDD not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bvpxor\b|\bvpxorq\b'; then \
>	echo "[PASS] Vector XOR detected in SM3 AVX2."; \
>else \
>	echo "[FAIL] Vector XOR not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bvpslld\b'; then \
>	echo "[PASS] VPSLLD detected in SM3 AVX2."; \
>else \
>	echo "[FAIL] VPSLLD not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bvpsrld\b'; then \
>	echo "[PASS] VPSRLD detected in SM3 AVX2."; \
>else \
>	echo "[FAIL] VPSRLD not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX2_OBJECT) \
>	| grep -Eiq '\bzmm[0-9]+\b'; then \
>	echo "[FAIL] Unexpected ZMM register in AVX2 implementation."; \
>	exit 1; \
>else \
>	echo "[PASS] No AVX512 ZMM register in AVX2 implementation."; \
>fi


# ===== SM3 AVX512-X16 TARGETS =====

AVX512_IMPL_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mavx512f

AVX512_TEST_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-avx \
	-mno-avx2 \
	-mno-avx512f

SM3_AVX512_OBJECT := \
	$(BUILD_DIR)/sm3_avx512.o

SM3_AVX512_TEST_OBJECT := \
	$(BUILD_DIR)/test_sm3_avx512.o

SM3_AVX512_TEST := \
	$(BUILD_DIR)/test_sm3_avx512

.PHONY: \
	build-avx512 \
	test-avx512 \
	inspect-avx512

$(SM3_AVX512_OBJECT): src/sm3_avx512.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AVX512_IMPL_FLAGS) \
>	-c src/sm3_avx512.c \
>	-o $(SM3_AVX512_OBJECT)

$(SM3_AVX512_TEST_OBJECT): tests/test_sm3_avx512.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AVX512_TEST_FLAGS) \
>	-c tests/test_sm3_avx512.c \
>	-o $(SM3_AVX512_TEST_OBJECT)

$(SM3_AVX512_TEST): \
	$(SM3_REF_OBJECT) \
	$(SM3_AVX512_OBJECT) \
	$(SM3_AVX512_TEST_OBJECT)
>$(CC) \
>	$(SM3_REF_OBJECT) \
>	$(SM3_AVX512_OBJECT) \
>	$(SM3_AVX512_TEST_OBJECT) \
>	-o $(SM3_AVX512_TEST)

build-avx512: $(SM3_AVX512_TEST)
>@echo "[PASS] SM3 AVX512-X16 build completed."

test-avx512: $(SM3_AVX512_TEST)
>@if grep -qw avx512f /proc/cpuinfo; then \
>	./$(SM3_AVX512_TEST); \
>else \
>	echo "[SKIP] Host CPU does not support AVX512F."; \
>	echo "[INFO] AVX512 binary compiled successfully."; \
>fi

inspect-avx512: $(SM3_AVX512_TEST)
>@if objdump -d -M intel $(SM3_AVX512_OBJECT) \
>	| grep -Eiq '\bzmm[0-9]+\b'; then \
>	echo "[PASS] ZMM registers detected in SM3 AVX512."; \
>else \
>	echo "[FAIL] No ZMM register detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX512_OBJECT) \
>	| grep -Eiq '\bvpaddd\b'; then \
>	echo "[PASS] VPADDD detected in SM3 AVX512."; \
>else \
>	echo "[FAIL] VPADDD not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX512_OBJECT) \
>	| grep -Eiq '\bvpxord\b|\bvpxor\b|\bvpternlogd\b'; then \
>	echo "[PASS] Vector Boolean instruction detected."; \
>else \
>	echo "[FAIL] Vector Boolean instruction not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(SM3_AVX512_OBJECT) \
>	| grep -Eiq '\bvprold\b|\bvpslld\b|\bvpsrld\b'; then \
>	echo "[PASS] Vector rotate/shift instruction detected."; \
>else \
>	echo "[FAIL] Vector rotate/shift instruction not detected."; \
>	exit 1; \
>fi


# ===== SM3 ARM64 NEON-X4 TARGETS =====

ARM64_BUILD_DIR := \
	$(BUILD_DIR)/arm64

ARM64_NEON_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-march=armv8-a+simd

ARM64_SM3_REF_OBJECT := \
	$(ARM64_BUILD_DIR)/sm3_ref.o

ARM64_SM3_NEON_OBJECT := \
	$(ARM64_BUILD_DIR)/sm3_neon.o

ARM64_SM3_NEON_TEST_OBJECT := \
	$(ARM64_BUILD_DIR)/test_sm3_neon.o

ARM64_SM3_NEON_TEST := \
	$(ARM64_BUILD_DIR)/test_sm3_neon

.PHONY: \
	build-neon \
	test-neon \
	inspect-neon

$(ARM64_BUILD_DIR):
>mkdir -p $(ARM64_BUILD_DIR)

$(ARM64_SM3_REF_OBJECT): src/sm3_ref.c include/sm3.h | $(ARM64_BUILD_DIR)
>$(ARM64_CC) $(CPPFLAGS) $(ARM64_NEON_FLAGS) \
>	-c src/sm3_ref.c \
>	-o $(ARM64_SM3_REF_OBJECT)

$(ARM64_SM3_NEON_OBJECT): src/sm3_neon.c include/sm3.h | $(ARM64_BUILD_DIR)
>$(ARM64_CC) $(CPPFLAGS) $(ARM64_NEON_FLAGS) \
>	-c src/sm3_neon.c \
>	-o $(ARM64_SM3_NEON_OBJECT)

$(ARM64_SM3_NEON_TEST_OBJECT): tests/test_sm3_neon.c include/sm3.h | $(ARM64_BUILD_DIR)
>$(ARM64_CC) $(CPPFLAGS) $(ARM64_NEON_FLAGS) \
>	-c tests/test_sm3_neon.c \
>	-o $(ARM64_SM3_NEON_TEST_OBJECT)

$(ARM64_SM3_NEON_TEST): \
	$(ARM64_SM3_REF_OBJECT) \
	$(ARM64_SM3_NEON_OBJECT) \
	$(ARM64_SM3_NEON_TEST_OBJECT)
>$(ARM64_CC) \
>	$(ARM64_SM3_REF_OBJECT) \
>	$(ARM64_SM3_NEON_OBJECT) \
>	$(ARM64_SM3_NEON_TEST_OBJECT) \
>	-o $(ARM64_SM3_NEON_TEST)

build-neon: $(ARM64_SM3_NEON_TEST)
>@echo "[PASS] ARM64 NEON-X4 build completed."

test-neon: $(ARM64_SM3_NEON_TEST)
>qemu-aarch64 \
>	-L /usr/aarch64-linux-gnu \
>	./$(ARM64_SM3_NEON_TEST)

inspect-neon: $(ARM64_SM3_NEON_OBJECT)
>@if aarch64-linux-gnu-objdump -d $(ARM64_SM3_NEON_OBJECT) \
>	| grep -Eiq 'add[[:space:]]+v[0-9]+\.4s'; then \
>	echo "[PASS] NEON four-lane ADD instruction detected."; \
>else \
>	echo "[FAIL] NEON four-lane ADD instruction not detected."; \
>	exit 1; \
>fi
>@if aarch64-linux-gnu-objdump -d $(ARM64_SM3_NEON_OBJECT) \
>	| grep -Eiq 'eor[[:space:]]+v[0-9]+\.(16b|4s)'; then \
>	echo "[PASS] NEON vector XOR instruction detected."; \
>else \
>	echo "[FAIL] NEON vector XOR instruction not detected."; \
>	exit 1; \
>fi
>@if aarch64-linux-gnu-objdump -d $(ARM64_SM3_NEON_OBJECT) \
>	| grep -Eiq '(shl|ushr|sli|sri)[[:space:]]+v[0-9]+\.4s'; then \
>	echo "[PASS] NEON vector shift/rotate instruction detected."; \
>else \
>	echo "[FAIL] NEON vector shift/rotate instruction not detected."; \
>	exit 1; \
>fi


# ===== SM3 X86 BENCHMARK TARGETS =====

BENCH_X86_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-avx \
	-mno-avx2 \
	-mno-avx512f

BENCH_X86_OBJECT := \
	$(BUILD_DIR)/bench_sm3_x86.o

BENCH_X86_BINARY := \
	$(BUILD_DIR)/bench_sm3_x86

.PHONY: \
	build-bench-x86 \
	run-bench-x86

$(BENCH_X86_OBJECT): bench/bench_sm3_x86.c include/sm3.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(BENCH_X86_FLAGS) \
>	-c bench/bench_sm3_x86.c \
>	-o $(BENCH_X86_OBJECT)

$(BENCH_X86_BINARY): \
	$(SM3_REF_OBJECT) \
	$(SM3_AVX2_OBJECT) \
	$(SM3_AVX512_OBJECT) \
	$(BENCH_X86_OBJECT)
>$(CC) \
>	$(SM3_REF_OBJECT) \
>	$(SM3_AVX2_OBJECT) \
>	$(SM3_AVX512_OBJECT) \
>	$(BENCH_X86_OBJECT) \
>	-o $(BENCH_X86_BINARY)

build-bench-x86: $(BENCH_X86_BINARY)
>@echo "[PASS] x86 benchmark build completed."

run-bench-x86: $(BENCH_X86_BINARY)
>./$(BENCH_X86_BINARY)
