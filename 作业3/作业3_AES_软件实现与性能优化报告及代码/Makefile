CC := gcc

# 使用 > 作为命令前缀，避免 Tab 被复制为空格
.RECIPEPREFIX := >

CPPFLAGS := -Iinclude

COMMON_FLAGS := \
	-std=c11 \
	-Wall \
	-Wextra \
	-Wpedantic \
	-Wshadow \
	-Wconversion

# 基础版本：关闭自动向量化和密码指令
REF_FLAGS := \
	$(COMMON_FLAGS) \
	-O2 \
	-fno-tree-vectorize \
	-mno-aes \
	-mno-pclmul

# T-table 版本：允许普通编译优化，
# 但仍禁止 AES-NI 和 PCLMULQDQ
TTABLE_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-mno-aes \
	-mno-pclmul

BUILD_DIR := build

REF_OBJECT := $(BUILD_DIR)/aes_ref.o
REF_TEST_OBJECT := $(BUILD_DIR)/test_aes_ref.o
REF_TEST := $(BUILD_DIR)/test_aes_ref

TTABLE_OBJECT := $(BUILD_DIR)/aes_ttable.o
TTABLE_TEST_OBJECT := $(BUILD_DIR)/test_aes_ttable.o
TTABLE_TEST := $(BUILD_DIR)/test_aes_ttable

.PHONY: \
	all \
	test \
	test-ref \
	test-ttable \
	inspect-ref \
	inspect-ttable \
	clean

all: $(REF_TEST) $(TTABLE_TEST)

$(BUILD_DIR):
>mkdir -p $(BUILD_DIR)

$(REF_OBJECT): src/aes_ref.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(REF_FLAGS) \
>	-c src/aes_ref.c \
>	-o $(REF_OBJECT)

$(REF_TEST_OBJECT): tests/test_aes_ref.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(REF_FLAGS) \
>	-c tests/test_aes_ref.c \
>	-o $(REF_TEST_OBJECT)

$(REF_TEST): $(REF_OBJECT) $(REF_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(REF_TEST_OBJECT) \
>	-o $(REF_TEST)

$(TTABLE_OBJECT): src/aes_ttable.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(TTABLE_FLAGS) \
>	-c src/aes_ttable.c \
>	-o $(TTABLE_OBJECT)

$(TTABLE_TEST_OBJECT): tests/test_aes_ttable.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(TTABLE_FLAGS) \
>	-c tests/test_aes_ttable.c \
>	-o $(TTABLE_TEST_OBJECT)

$(TTABLE_TEST): \
	$(REF_OBJECT) \
	$(TTABLE_OBJECT) \
	$(TTABLE_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(TTABLE_OBJECT) \
>	$(TTABLE_TEST_OBJECT) \
>	-o $(TTABLE_TEST)

test: test-ref test-ttable

test-ref: $(REF_TEST)
>./$(REF_TEST)

test-ttable: $(TTABLE_TEST)
>./$(TTABLE_TEST)

inspect-ref: $(REF_TEST)
>@if objdump -d -M intel $(REF_TEST) \
>	| grep -Eiq \
>	'aesenc|aesenclast|aesdec|aesdeclast|pclmul'; then \
>	echo "[FAIL] Advanced crypto instruction detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No AES-NI or PCLMULQDQ instruction detected."; \
>fi

inspect-ttable: $(TTABLE_TEST)
>@if objdump -d -M intel $(TTABLE_TEST) \
>	| grep -Eiq \
>	'aesenc|aesenclast|aesdec|aesdeclast|pclmul'; then \
>	echo "[FAIL] Advanced crypto instruction detected."; \
>	exit 1; \
>else \
>	echo "[PASS] T-table version contains no AES-NI or PCLMULQDQ."; \
>fi

clean:
>rm -rf $(BUILD_DIR)


# ===== AES BENCHMARK TARGETS =====

BENCH_COMMON_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-aes \
	-mno-pclmul

BENCH_SHUFFLE_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mssse3 \
	-mno-aes \
	-mno-pclmul

BENCH_REF_OBJECT := \
	$(BUILD_DIR)/aes_ref_bench.o

BENCH_TTABLE_OBJECT := \
	$(BUILD_DIR)/aes_ttable_bench.o

BENCH_SHUFFLE_OBJECT := \
	$(BUILD_DIR)/aes_shuffle_bench.o

BENCH_DRIVER_OBJECT := \
	$(BUILD_DIR)/benchmark_aes.o

AES_BENCHMARK := \
	$(BUILD_DIR)/benchmark_aes

.PHONY: benchmark-build benchmark benchmark-csv

$(BENCH_REF_OBJECT): src/aes_ref.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(BENCH_COMMON_FLAGS) \
>	-c src/aes_ref.c \
>	-o $(BENCH_REF_OBJECT)

$(BENCH_TTABLE_OBJECT): src/aes_ttable.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(BENCH_COMMON_FLAGS) \
>	-c src/aes_ttable.c \
>	-o $(BENCH_TTABLE_OBJECT)

$(BENCH_SHUFFLE_OBJECT): src/aes_shuffle.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(BENCH_SHUFFLE_FLAGS) \
>	-c src/aes_shuffle.c \
>	-o $(BENCH_SHUFFLE_OBJECT)

$(BENCH_DRIVER_OBJECT): bench/benchmark_aes.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(BENCH_COMMON_FLAGS) \
>	-c bench/benchmark_aes.c \
>	-o $(BENCH_DRIVER_OBJECT)

$(AES_BENCHMARK): \
	$(BENCH_REF_OBJECT) \
	$(BENCH_TTABLE_OBJECT) \
	$(BENCH_SHUFFLE_OBJECT) \
	$(BENCH_DRIVER_OBJECT)
>$(CC) \
>	$(BENCH_REF_OBJECT) \
>	$(BENCH_TTABLE_OBJECT) \
>	$(BENCH_SHUFFLE_OBJECT) \
>	$(BENCH_DRIVER_OBJECT) \
>	-o $(AES_BENCHMARK)

benchmark-build: $(AES_BENCHMARK)

benchmark: $(AES_BENCHMARK)
>./$(AES_BENCHMARK)

benchmark-csv: $(AES_BENCHMARK)
>./$(AES_BENCHMARK) --csv


# ===== AES SHUFFLE TARGETS =====

# 使用手工 SSSE3/PSHUFB 实现。
# 关闭自动向量化，避免编译器自行生成其他 SIMD 代码。
# 同时禁止 AES-NI 和 PCLMULQDQ。
SHUFFLE_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mssse3 \
	-mno-aes \
	-mno-pclmul

SHUFFLE_OBJECT := \
	$(BUILD_DIR)/aes_shuffle.o

SHUFFLE_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_shuffle.o

SHUFFLE_TEST := \
	$(BUILD_DIR)/test_aes_shuffle

.PHONY: \
	test-shuffle \
	inspect-shuffle

$(SHUFFLE_OBJECT): src/aes_shuffle.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(SHUFFLE_FLAGS) \
>	-c src/aes_shuffle.c \
>	-o $(SHUFFLE_OBJECT)

$(SHUFFLE_TEST_OBJECT): tests/test_aes_shuffle.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(SHUFFLE_FLAGS) \
>	-c tests/test_aes_shuffle.c \
>	-o $(SHUFFLE_TEST_OBJECT)

$(SHUFFLE_TEST): \
	$(REF_OBJECT) \
	$(TTABLE_OBJECT) \
	$(SHUFFLE_OBJECT) \
	$(SHUFFLE_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(TTABLE_OBJECT) \
>	$(SHUFFLE_OBJECT) \
>	$(SHUFFLE_TEST_OBJECT) \
>	-o $(SHUFFLE_TEST)

test-shuffle: $(SHUFFLE_TEST)
>./$(SHUFFLE_TEST)

inspect-shuffle: $(SHUFFLE_TEST)
>@if ! objdump -d -M intel $(SHUFFLE_TEST) \
>	| grep -Eiq 'pshufb'; then \
>	echo "[FAIL] PSHUFB instruction was not found."; \
>	exit 1; \
>else \
>	echo "[PASS] PSHUFB instruction detected."; \
>fi
>@if objdump -d -M intel $(SHUFFLE_TEST) \
>	| grep -Eiq \
>	'aesenc|aesenclast|aesdec|aesdeclast|pclmul'; then \
>	echo "[FAIL] Forbidden crypto instruction detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No AES-NI or PCLMULQDQ detected."; \
>fi


# ===== AES-NI TARGETS =====

# -maes：允许 AES-NI intrinsic。
# -mno-avx：确保使用传统 XMM AESENC，而不是更宽的 VAES。
# -mno-pclmul：本阶段不使用 GCM 的无进位乘法。
AESNI_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

AESNI_OBJECT := \
	$(BUILD_DIR)/aes_aesni.o

AESNI_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_aesni.o

AESNI_TEST := \
	$(BUILD_DIR)/test_aes_aesni

.PHONY: \
	test-aesni \
	inspect-aesni

$(AESNI_OBJECT): src/aes_aesni.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AESNI_FLAGS) \
>	-c src/aes_aesni.c \
>	-o $(AESNI_OBJECT)

$(AESNI_TEST_OBJECT): tests/test_aes_aesni.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(AESNI_FLAGS) \
>	-c tests/test_aes_aesni.c \
>	-o $(AESNI_TEST_OBJECT)

$(AESNI_TEST): \
	$(REF_OBJECT) \
	$(AESNI_OBJECT) \
	$(AESNI_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(AESNI_OBJECT) \
>	$(AESNI_TEST_OBJECT) \
>	-o $(AESNI_TEST)

test-aesni: $(AESNI_TEST)
>./$(AESNI_TEST)

inspect-aesni: $(AESNI_TEST)
>@for instruction in \
>	aeskeygenassist \
>	aesimc \
>	aesenc \
>	aesenclast \
>	aesdec \
>	aesdeclast; do \
>	if ! objdump -d -M intel $(AESNI_TEST) \
>		| grep -qw "$$instruction"; then \
>		echo "[FAIL] $$instruction was not found."; \
>		exit 1; \
>	else \
>		echo "[PASS] $$instruction detected."; \
>	fi; \
>done
>@if objdump -d -M intel $(AESNI_TEST) \
>	| grep -Eiq 'vaes|pclmul'; then \
>	echo "[FAIL] VAES or PCLMULQDQ detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or PCLMULQDQ detected."; \
>fi


# ===== AES ALL-VERSION BENCHMARK =====

ALLBENCH_COMMON_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-aes \
	-mno-pclmul

ALLBENCH_SHUFFLE_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mssse3 \
	-mno-aes \
	-mno-pclmul

ALLBENCH_AESNI_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

ALLBENCH_REF_OBJECT := \
	$(BUILD_DIR)/allbench_aes_ref.o

ALLBENCH_TTABLE_OBJECT := \
	$(BUILD_DIR)/allbench_aes_ttable.o

ALLBENCH_SHUFFLE_OBJECT := \
	$(BUILD_DIR)/allbench_aes_shuffle.o

ALLBENCH_AESNI_OBJECT := \
	$(BUILD_DIR)/allbench_aes_aesni.o

ALLBENCH_DRIVER_OBJECT := \
	$(BUILD_DIR)/benchmark_aes_all.o

AES_ALL_BENCHMARK := \
	$(BUILD_DIR)/benchmark_aes_all

.PHONY: \
	benchmark-all-build \
	benchmark-all \
	benchmark-all-csv \
	inspect-benchmark-all

$(ALLBENCH_REF_OBJECT): src/aes_ref.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(ALLBENCH_COMMON_FLAGS) \
>	-c src/aes_ref.c \
>	-o $(ALLBENCH_REF_OBJECT)

$(ALLBENCH_TTABLE_OBJECT): src/aes_ttable.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(ALLBENCH_COMMON_FLAGS) \
>	-c src/aes_ttable.c \
>	-o $(ALLBENCH_TTABLE_OBJECT)

$(ALLBENCH_SHUFFLE_OBJECT): src/aes_shuffle.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(ALLBENCH_SHUFFLE_FLAGS) \
>	-c src/aes_shuffle.c \
>	-o $(ALLBENCH_SHUFFLE_OBJECT)

$(ALLBENCH_AESNI_OBJECT): src/aes_aesni.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(ALLBENCH_AESNI_FLAGS) \
>	-c src/aes_aesni.c \
>	-o $(ALLBENCH_AESNI_OBJECT)

$(ALLBENCH_DRIVER_OBJECT): bench/benchmark_aes_all.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(ALLBENCH_COMMON_FLAGS) \
>	-c bench/benchmark_aes_all.c \
>	-o $(ALLBENCH_DRIVER_OBJECT)

$(AES_ALL_BENCHMARK): \
	$(ALLBENCH_REF_OBJECT) \
	$(ALLBENCH_TTABLE_OBJECT) \
	$(ALLBENCH_SHUFFLE_OBJECT) \
	$(ALLBENCH_AESNI_OBJECT) \
	$(ALLBENCH_DRIVER_OBJECT)
>$(CC) \
>	$(ALLBENCH_REF_OBJECT) \
>	$(ALLBENCH_TTABLE_OBJECT) \
>	$(ALLBENCH_SHUFFLE_OBJECT) \
>	$(ALLBENCH_AESNI_OBJECT) \
>	$(ALLBENCH_DRIVER_OBJECT) \
>	-o $(AES_ALL_BENCHMARK)

benchmark-all-build: $(AES_ALL_BENCHMARK)

benchmark-all: $(AES_ALL_BENCHMARK)
>./$(AES_ALL_BENCHMARK)

benchmark-all-csv: $(AES_ALL_BENCHMARK)
>./$(AES_ALL_BENCHMARK) --csv

inspect-benchmark-all: $(AES_ALL_BENCHMARK)
>@if objdump -d -M intel $(AES_ALL_BENCHMARK) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(AES_ALL_BENCHMARK) \
>	| grep -Eiq '\bpshufb\b'; then \
>	echo "[PASS] PSHUFB detected."; \
>else \
>	echo "[FAIL] PSHUFB not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(AES_ALL_BENCHMARK) \
>	| grep -Eiq '\bvaes|pclmul'; then \
>	echo "[FAIL] VAES or PCLMULQDQ unexpectedly detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or PCLMULQDQ detected."; \
>fi


# ===== AES CTR TARGETS =====

CTR_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-aes \
	-mno-pclmul

CTR_OBJECT := \
	$(BUILD_DIR)/aes_ctr.o

CTR_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_ctr.o

CTR_TEST := \
	$(BUILD_DIR)/test_aes_ctr

.PHONY: \
	test-ctr \
	inspect-ctr

$(CTR_OBJECT): src/aes_ctr.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTR_FLAGS) \
>	-c src/aes_ctr.c \
>	-o $(CTR_OBJECT)

$(CTR_TEST_OBJECT): tests/test_aes_ctr.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTR_FLAGS) \
>	-c tests/test_aes_ctr.c \
>	-o $(CTR_TEST_OBJECT)

$(CTR_TEST): \
	$(REF_OBJECT) \
	$(TTABLE_OBJECT) \
	$(AESNI_OBJECT) \
	$(CTR_OBJECT) \
	$(CTR_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(TTABLE_OBJECT) \
>	$(AESNI_OBJECT) \
>	$(CTR_OBJECT) \
>	$(CTR_TEST_OBJECT) \
>	-o $(CTR_TEST)

test-ctr: $(CTR_TEST)
>./$(CTR_TEST)

inspect-ctr: $(CTR_TEST)
>@if objdump -d -M intel $(CTR_TEST) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected in CTR implementation."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(CTR_TEST) \
>	| grep -Eiq '\bvaes|pclmul'; then \
>	echo "[FAIL] VAES or PCLMULQDQ unexpectedly detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or PCLMULQDQ detected."; \
>fi


# ===== AES CTR BENCHMARK TARGETS =====

CTRBENCH_COMMON_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-mno-aes \
	-mno-pclmul

CTRBENCH_AESNI_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

CTRBENCH_REF_OBJECT := \
	$(BUILD_DIR)/ctrbench_aes_ref.o

CTRBENCH_TTABLE_OBJECT := \
	$(BUILD_DIR)/ctrbench_aes_ttable.o

CTRBENCH_AESNI_OBJECT := \
	$(BUILD_DIR)/ctrbench_aes_aesni.o

CTRBENCH_MODE_OBJECT := \
	$(BUILD_DIR)/ctrbench_aes_ctr.o

CTRBENCH_DRIVER_OBJECT := \
	$(BUILD_DIR)/benchmark_ctr.o

CTR_BENCHMARK := \
	$(BUILD_DIR)/benchmark_ctr

.PHONY: \
	benchmark-ctr-build \
	benchmark-ctr \
	benchmark-ctr-csv \
	inspect-benchmark-ctr

$(CTRBENCH_REF_OBJECT): src/aes_ref.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTRBENCH_COMMON_FLAGS) \
>	-c src/aes_ref.c \
>	-o $(CTRBENCH_REF_OBJECT)

$(CTRBENCH_TTABLE_OBJECT): src/aes_ttable.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTRBENCH_COMMON_FLAGS) \
>	-c src/aes_ttable.c \
>	-o $(CTRBENCH_TTABLE_OBJECT)

$(CTRBENCH_AESNI_OBJECT): src/aes_aesni.c include/aes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTRBENCH_AESNI_FLAGS) \
>	-c src/aes_aesni.c \
>	-o $(CTRBENCH_AESNI_OBJECT)

$(CTRBENCH_MODE_OBJECT): src/aes_ctr.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTRBENCH_COMMON_FLAGS) \
>	-c src/aes_ctr.c \
>	-o $(CTRBENCH_MODE_OBJECT)

$(CTRBENCH_DRIVER_OBJECT): bench/benchmark_ctr.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(CTRBENCH_COMMON_FLAGS) \
>	-c bench/benchmark_ctr.c \
>	-o $(CTRBENCH_DRIVER_OBJECT)

$(CTR_BENCHMARK): \
	$(CTRBENCH_REF_OBJECT) \
	$(CTRBENCH_TTABLE_OBJECT) \
	$(CTRBENCH_AESNI_OBJECT) \
	$(CTRBENCH_MODE_OBJECT) \
	$(CTRBENCH_DRIVER_OBJECT)
>$(CC) \
>	$(CTRBENCH_REF_OBJECT) \
>	$(CTRBENCH_TTABLE_OBJECT) \
>	$(CTRBENCH_AESNI_OBJECT) \
>	$(CTRBENCH_MODE_OBJECT) \
>	$(CTRBENCH_DRIVER_OBJECT) \
>	-o $(CTR_BENCHMARK)

benchmark-ctr-build: $(CTR_BENCHMARK)

benchmark-ctr: $(CTR_BENCHMARK)
>./$(CTR_BENCHMARK)

benchmark-ctr-csv: $(CTR_BENCHMARK)
>./$(CTR_BENCHMARK) --csv

inspect-benchmark-ctr: $(CTR_BENCHMARK)
>@if objdump -d -M intel $(CTR_BENCHMARK) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(CTR_BENCHMARK) \
>	| grep -Eiq '\bvaes|pclmul'; then \
>	echo "[FAIL] VAES or PCLMULQDQ unexpectedly detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or PCLMULQDQ detected."; \
>fi


# ===== AES GCM REFERENCE TARGETS =====

GCM_REF_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

GCM_REF_OBJECT := \
	$(BUILD_DIR)/aes_gcm_ref.o

GCM_REF_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_gcm_ref.o

GCM_REF_TEST := \
	$(BUILD_DIR)/test_aes_gcm_ref

.PHONY: \
	test-gcm-ref \
	inspect-gcm-ref

$(GCM_REF_OBJECT): src/aes_gcm_ref.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GCM_REF_FLAGS) \
>	-c src/aes_gcm_ref.c \
>	-o $(GCM_REF_OBJECT)

$(GCM_REF_TEST_OBJECT): tests/test_aes_gcm_ref.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GCM_REF_FLAGS) \
>	-c tests/test_aes_gcm_ref.c \
>	-o $(GCM_REF_TEST_OBJECT)

$(GCM_REF_TEST): \
	$(AESNI_OBJECT) \
	$(GCM_REF_OBJECT) \
	$(GCM_REF_TEST_OBJECT)
>$(CC) \
>	$(AESNI_OBJECT) \
>	$(GCM_REF_OBJECT) \
>	$(GCM_REF_TEST_OBJECT) \
>	-o $(GCM_REF_TEST)

test-gcm-ref: $(GCM_REF_TEST)
>./$(GCM_REF_TEST)

inspect-gcm-ref: $(GCM_REF_TEST)
>@if objdump -d -M intel $(GCM_REF_TEST) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(GCM_REF_TEST) \
>	| grep -Eiq 'pclmul|vpclmul'; then \
>	echo "[FAIL] PCLMUL unexpectedly detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No PCLMULQDQ detected in reference GHASH."; \
>fi


# ===== AES GCM PCLMUL TARGETS =====

GCM_PCLMUL_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-mpclmul \
	-mssse3 \
	-mno-avx

GCM_PCLMUL_OBJECT := \
	$(BUILD_DIR)/aes_gcm_pclmul.o

GCM_PCLMUL_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_gcm_pclmul.o

GCM_PCLMUL_TEST := \
	$(BUILD_DIR)/test_aes_gcm_pclmul

.PHONY: \
	test-gcm-pclmul \
	inspect-gcm-pclmul

$(GCM_PCLMUL_OBJECT): src/aes_gcm_pclmul.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GCM_PCLMUL_FLAGS) \
>	-c src/aes_gcm_pclmul.c \
>	-o $(GCM_PCLMUL_OBJECT)

$(GCM_PCLMUL_TEST_OBJECT): tests/test_aes_gcm_pclmul.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GCM_PCLMUL_FLAGS) \
>	-c tests/test_aes_gcm_pclmul.c \
>	-o $(GCM_PCLMUL_TEST_OBJECT)

$(GCM_PCLMUL_TEST): \
	$(AESNI_OBJECT) \
	$(GCM_REF_OBJECT) \
	$(GCM_PCLMUL_OBJECT) \
	$(GCM_PCLMUL_TEST_OBJECT)
>$(CC) \
>	$(AESNI_OBJECT) \
>	$(GCM_REF_OBJECT) \
>	$(GCM_PCLMUL_OBJECT) \
>	$(GCM_PCLMUL_TEST_OBJECT) \
>	-o $(GCM_PCLMUL_TEST)

test-gcm-pclmul: $(GCM_PCLMUL_TEST)
>./$(GCM_PCLMUL_TEST)

inspect-gcm-pclmul: $(GCM_PCLMUL_TEST)
>@if objdump -d -M intel $(GCM_PCLMUL_TEST) \
>	| grep -Eiq 'pclmul'; then \
>	echo "[PASS] PCLMULQDQ detected."; \
>else \
>	echo "[FAIL] PCLMULQDQ not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(GCM_PCLMUL_TEST) \
>	| grep -Eiq '\bpshufb\b'; then \
>	echo "[PASS] PSHUFB detected."; \
>else \
>	echo "[FAIL] PSHUFB not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(GCM_PCLMUL_TEST) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(GCM_PCLMUL_TEST) \
>	| grep -Eiq 'vpclmul|vaes'; then \
>	echo "[FAIL] VAES or VPCLMUL unexpectedly detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or VPCLMUL detected."; \
>fi


# ===== DIRECT GHASH PCLMUL TEST =====

GHASH_TEST_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-mpclmul \
	-mssse3 \
	-mno-avx

GHASH_TEST_OBJECT := \
	$(BUILD_DIR)/test_ghash_pclmul.o

GHASH_DIRECT_TEST := \
	$(BUILD_DIR)/test_ghash_pclmul

.PHONY: \
	test-ghash-pclmul \
	inspect-ghash-pclmul

$(GHASH_TEST_OBJECT): tests/test_ghash_pclmul.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GHASH_TEST_FLAGS) \
>	-c tests/test_ghash_pclmul.c \
>	-o $(GHASH_TEST_OBJECT)

$(GHASH_DIRECT_TEST): \
	$(AESNI_OBJECT) \
	$(GCM_PCLMUL_OBJECT) \
	$(GHASH_TEST_OBJECT)
>$(CC) \
>	$(AESNI_OBJECT) \
>	$(GCM_PCLMUL_OBJECT) \
>	$(GHASH_TEST_OBJECT) \
>	-o $(GHASH_DIRECT_TEST)

test-ghash-pclmul: $(GHASH_DIRECT_TEST)
>./$(GHASH_DIRECT_TEST)

inspect-ghash-pclmul: $(GHASH_DIRECT_TEST)
>@if objdump -d -M intel $(GHASH_DIRECT_TEST) \
>	| grep -Eiq 'pclmul'; then \
>	echo "[PASS] PCLMULQDQ detected in direct GHASH test."; \
>else \
>	echo "[FAIL] PCLMULQDQ not detected."; \
>	exit 1; \
>fi


# ===== AES GCM BENCHMARK TARGETS =====

GCM_BENCH_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-mpclmul \
	-mssse3 \
	-mno-avx

GCM_BENCH_OBJECT := \
	$(BUILD_DIR)/benchmark_gcm.o

GCM_BENCHMARK := \
	$(BUILD_DIR)/benchmark_gcm

.PHONY: \
	benchmark-gcm-build \
	benchmark-gcm \
	benchmark-gcm-csv

$(GCM_BENCH_OBJECT): bench/benchmark_gcm.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(GCM_BENCH_FLAGS) \
>	-c bench/benchmark_gcm.c \
>	-o $(GCM_BENCH_OBJECT)

$(GCM_BENCHMARK): \
	$(AESNI_OBJECT) \
	$(GCM_REF_OBJECT) \
	$(GCM_PCLMUL_OBJECT) \
	$(GCM_BENCH_OBJECT)
>$(CC) \
>	$(AESNI_OBJECT) \
>	$(GCM_REF_OBJECT) \
>	$(GCM_PCLMUL_OBJECT) \
>	$(GCM_BENCH_OBJECT) \
>	-o $(GCM_BENCHMARK)

benchmark-gcm-build: $(GCM_BENCHMARK)

benchmark-gcm: $(GCM_BENCHMARK)
>./$(GCM_BENCHMARK)

benchmark-gcm-csv: $(GCM_BENCHMARK)
>./$(GCM_BENCHMARK) --csv


# ===== AES XTS TARGETS =====

XTS_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

XTS_OBJECT := \
	$(BUILD_DIR)/aes_xts.o

XTS_TEST_OBJECT := \
	$(BUILD_DIR)/test_aes_xts.o

XTS_TEST := \
	$(BUILD_DIR)/test_aes_xts

.PHONY: \
	test-xts \
	inspect-xts

$(XTS_OBJECT): src/aes_xts.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(XTS_FLAGS) \
>	-c src/aes_xts.c \
>	-o $(XTS_OBJECT)

$(XTS_TEST_OBJECT): tests/test_aes_xts.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(XTS_FLAGS) \
>	-c tests/test_aes_xts.c \
>	-o $(XTS_TEST_OBJECT)

$(XTS_TEST): \
	$(REF_OBJECT) \
	$(AESNI_OBJECT) \
	$(XTS_OBJECT) \
	$(XTS_TEST_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(AESNI_OBJECT) \
>	$(XTS_OBJECT) \
>	$(XTS_TEST_OBJECT) \
>	-lcrypto \
>	-o $(XTS_TEST)

test-xts: $(XTS_TEST)
>./$(XTS_TEST)

inspect-xts: $(XTS_TEST)
>@if objdump -d -M intel $(XTS_TEST) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected in XTS."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(XTS_TEST) \
>	| grep -Eiq '\baesdec\b'; then \
>	echo "[PASS] AESDEC detected in XTS."; \
>else \
>	echo "[FAIL] AESDEC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(XTS_TEST) \
>	| grep -Eiq '\bvaes|pclmul'; then \
>	echo "[FAIL] Unexpected VAES or PCLMUL detected."; \
>	exit 1; \
>else \
>	echo "[PASS] No VAES or PCLMUL detected in XTS."; \
>fi


# ===== AES XTS BENCHMARK TARGETS =====

XTS_BENCH_FLAGS := \
	$(COMMON_FLAGS) \
	-O3 \
	-fno-tree-vectorize \
	-maes \
	-msse2 \
	-mno-avx \
	-mno-pclmul

XTS_BENCH_OBJECT := \
	$(BUILD_DIR)/benchmark_xts.o

XTS_BENCHMARK := \
	$(BUILD_DIR)/benchmark_xts

.PHONY: \
	benchmark-xts-build \
	benchmark-xts \
	benchmark-xts-csv \
	inspect-benchmark-xts

$(XTS_BENCH_OBJECT): bench/benchmark_xts.c include/aes.h include/modes.h | $(BUILD_DIR)
>$(CC) $(CPPFLAGS) $(XTS_BENCH_FLAGS) \
>	-c bench/benchmark_xts.c \
>	-o $(XTS_BENCH_OBJECT)

$(XTS_BENCHMARK): \
	$(REF_OBJECT) \
	$(AESNI_OBJECT) \
	$(XTS_OBJECT) \
	$(XTS_BENCH_OBJECT)
>$(CC) \
>	$(REF_OBJECT) \
>	$(AESNI_OBJECT) \
>	$(XTS_OBJECT) \
>	$(XTS_BENCH_OBJECT) \
>	-o $(XTS_BENCHMARK)

benchmark-xts-build: $(XTS_BENCHMARK)

benchmark-xts: $(XTS_BENCHMARK)
>./$(XTS_BENCHMARK)

benchmark-xts-csv: $(XTS_BENCHMARK)
>./$(XTS_BENCHMARK) --csv

inspect-benchmark-xts: $(XTS_BENCHMARK)
>@if objdump -d -M intel $(XTS_BENCHMARK) \
>	| grep -Eiq '\baesenc\b'; then \
>	echo "[PASS] AESENC detected in XTS benchmark."; \
>else \
>	echo "[FAIL] AESENC not detected."; \
>	exit 1; \
>fi
>@if objdump -d -M intel $(XTS_BENCHMARK) \
>	| grep -Eiq '\baesdec\b'; then \
>	echo "[PASS] AESDEC detected in XTS benchmark."; \
>else \
>	echo "[FAIL] AESDEC not detected."; \
>	exit 1; \
>fi
