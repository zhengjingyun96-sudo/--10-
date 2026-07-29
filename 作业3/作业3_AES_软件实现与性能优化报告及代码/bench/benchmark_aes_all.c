#define _GNU_SOURCE

#include "aes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DATA_SIZE \
    ((size_t)8U * 1024U * 1024U)

#define SAMPLE_COUNT 15U
#define WARMUP_COUNT 2U

static volatile uint8_t benchmark_sink = 0;

typedef void (*encrypt_buffer_fn)(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

typedef struct {
    const char *name;
    encrypt_buffer_fn encrypt;
    const void *context;
    double median_seconds;
    double mib_per_second;
    double ns_per_block;
    double speedup;
} implementation_result;

static double now_seconds(void)
{
    struct timespec ts;

    if (clock_gettime(
            CLOCK_MONOTONIC_RAW,
            &ts
        ) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }

    return (double)ts.tv_sec +
           (double)ts.tv_nsec * 1.0e-9;
}

static int compare_double(
    const void *left,
    const void *right
)
{
    const double a =
        *(const double *)left;

    const double b =
        *(const double *)right;

    if (a < b) {
        return -1;
    }

    if (a > b) {
        return 1;
    }

    return 0;
}

static void fill_test_data(
    uint8_t *buffer,
    size_t length
)
{
    uint64_t state =
        UINT64_C(0x123456789abcdef0);

    for (size_t i = 0; i < length; ++i) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;

        buffer[i] = (uint8_t)state;
    }
}

/* 基础 AES，每次处理 1 个分组。 */
static void encrypt_ref_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_ref_ctx *ctx =
        (const aes128_ref_ctx *)context;

    for (size_t offset = 0;
         offset < length;
         offset += 16U) {
        aes128_ref_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );
    }
}

/* T-table，每次处理 1 个分组。 */
static void encrypt_ttable_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_ttable_ctx *ctx =
        (const aes128_ttable_ctx *)context;

    for (size_t offset = 0;
         offset < length;
         offset += 16U) {
        aes128_ttable_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );
    }
}

/* Shuffle，每次处理 1 个分组。 */
static void encrypt_shuffle_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_shuffle_ctx *ctx =
        (const aes128_shuffle_ctx *)context;

    for (size_t offset = 0;
         offset < length;
         offset += 16U) {
        aes128_shuffle_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );
    }
}

/* AES-NI 单路，每次处理 1 个分组。 */
static void encrypt_aesni_1way_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_aesni_ctx *ctx =
        (const aes128_aesni_ctx *)context;

    for (size_t offset = 0;
         offset < length;
         offset += 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );
    }
}

/* AES-NI 四路，每次处理 64 字节。 */
static void encrypt_aesni_4way_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_aesni_ctx *ctx =
        (const aes128_aesni_ctx *)context;

    size_t offset = 0;

    while ((length - offset) >= 64U) {
        aes128_aesni_encrypt4(
            ctx,
            &input[offset],
            &output[offset]
        );

        offset += 64U;
    }

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );

        offset += 16U;
    }
}

/* AES-NI 八路，每次处理 128 字节。 */
static void encrypt_aesni_8way_buffer(
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    const aes128_aesni_ctx *ctx =
        (const aes128_aesni_ctx *)context;

    size_t offset = 0;

    while ((length - offset) >= 128U) {
        aes128_aesni_encrypt8(
            ctx,
            &input[offset],
            &output[offset]
        );

        offset += 128U;
    }

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            &input[offset],
            &output[offset]
        );

        offset += 16U;
    }
}

static double benchmark_one(
    encrypt_buffer_fn encrypt,
    const void *context,
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    double samples[SAMPLE_COUNT];

    for (unsigned warmup = 0;
         warmup < WARMUP_COUNT;
         ++warmup) {
        encrypt(
            context,
            input,
            output,
            length
        );

        benchmark_sink ^=
            output[
                ((size_t)warmup * 4093U) %
                length
            ];
    }

    for (unsigned sample = 0;
         sample < SAMPLE_COUNT;
         ++sample) {
        const double start =
            now_seconds();

        encrypt(
            context,
            input,
            output,
            length
        );

        const double end =
            now_seconds();

        samples[sample] =
            end - start;

        benchmark_sink ^=
            output[
                ((size_t)sample * 8191U) %
                length
            ];
    }

    qsort(
        samples,
        SAMPLE_COUNT,
        sizeof(samples[0]),
        compare_double
    );

    return samples[SAMPLE_COUNT / 2U];
}

static int verify_one(
    const implementation_result *implementation,
    const uint8_t *input,
    const uint8_t *reference_output,
    uint8_t *temporary_output,
    size_t length
)
{
    implementation->encrypt(
        implementation->context,
        input,
        temporary_output,
        length
    );

    if (memcmp(
            reference_output,
            temporary_output,
            length
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] Output mismatch: %s\n",
            implementation->name
        );

        return -1;
    }

    return 0;
}

int main(
    int argc,
    char *argv[]
)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes")) {
        fprintf(
            stderr,
            "[SKIP] AES-NI is not available.\n"
        );

        return 77;
    }
#else
    fprintf(
        stderr,
        "[SKIP] x86 AES-NI is required.\n"
    );

    return 77;
#endif

    const int csv_mode =
        argc >= 2 &&
        strcmp(argv[1], "--csv") == 0;

    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f
    };

    uint8_t *input =
        aligned_alloc(64, DATA_SIZE);

    uint8_t *reference_output =
        aligned_alloc(64, DATA_SIZE);

    uint8_t *temporary_output =
        aligned_alloc(64, DATA_SIZE);

    if (input == NULL ||
        reference_output == NULL ||
        temporary_output == NULL) {
        fprintf(
            stderr,
            "[FAIL] Memory allocation failed.\n"
        );

        free(input);
        free(reference_output);
        free(temporary_output);

        return EXIT_FAILURE;
    }

    fill_test_data(
        input,
        DATA_SIZE
    );

    aes128_ref_ctx ref_ctx;
    aes128_ttable_ctx ttable_ctx;
    aes128_shuffle_ctx shuffle_ctx;
    aes128_aesni_ctx aesni_ctx;

    if (aes128_ref_setkey(
            &ref_ctx,
            key
        ) != 0 ||
        aes128_ttable_setkey(
            &ttable_ctx,
            key
        ) != 0 ||
        aes128_shuffle_setkey(
            &shuffle_ctx,
            key
        ) != 0 ||
        aes128_aesni_setkey(
            &aesni_ctx,
            key
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] Key setup failed.\n"
        );

        free(input);
        free(reference_output);
        free(temporary_output);

        return EXIT_FAILURE;
    }

    implementation_result implementations[] = {
        {
            "AES-REF",
            encrypt_ref_buffer,
            &ref_ctx,
            0.0,
            0.0,
            0.0,
            1.0
        },
        {
            "AES-TTABLE",
            encrypt_ttable_buffer,
            &ttable_ctx,
            0.0,
            0.0,
            0.0,
            0.0
        },
        {
            "AES-SHUFFLE",
            encrypt_shuffle_buffer,
            &shuffle_ctx,
            0.0,
            0.0,
            0.0,
            0.0
        },
        {
            "AES-NI-1WAY",
            encrypt_aesni_1way_buffer,
            &aesni_ctx,
            0.0,
            0.0,
            0.0,
            0.0
        },
        {
            "AES-NI-4WAY",
            encrypt_aesni_4way_buffer,
            &aesni_ctx,
            0.0,
            0.0,
            0.0,
            0.0
        },
        {
            "AES-NI-8WAY",
            encrypt_aesni_8way_buffer,
            &aesni_ctx,
            0.0,
            0.0,
            0.0,
            0.0
        }
    };

    const size_t implementation_count =
        sizeof(implementations) /
        sizeof(implementations[0]);

    /*
     * 先用基础版本生成正确输出。
     */
    encrypt_ref_buffer(
        &ref_ctx,
        input,
        reference_output,
        DATA_SIZE
    );

    /*
     * 性能测试前验证全部版本输出一致。
     */
    for (size_t i = 1;
         i < implementation_count;
         ++i) {
        if (verify_one(
                &implementations[i],
                input,
                reference_output,
                temporary_output,
                DATA_SIZE
            ) != 0) {
            free(input);
            free(reference_output);
            free(temporary_output);

            return EXIT_FAILURE;
        }
    }

    /*
     * 依次测试六个实现。
     */
    for (size_t i = 0;
         i < implementation_count;
         ++i) {
        implementations[i].median_seconds =
            benchmark_one(
                implementations[i].encrypt,
                implementations[i].context,
                input,
                temporary_output,
                DATA_SIZE
            );

        implementations[i].mib_per_second =
            ((double)DATA_SIZE /
             (1024.0 * 1024.0)) /
            implementations[i].median_seconds;

        implementations[i].ns_per_block =
            implementations[i].median_seconds *
            1.0e9 /
            ((double)DATA_SIZE / 16.0);
    }

    const double reference_seconds =
        implementations[0].median_seconds;

    for (size_t i = 0;
         i < implementation_count;
         ++i) {
        implementations[i].speedup =
            reference_seconds /
            implementations[i].median_seconds;
    }

    if (csv_mode) {
        printf(
            "implementation,data_bytes,samples,"
            "median_seconds,mib_per_second,"
            "ns_per_block,speedup_vs_reference\n"
        );

        for (size_t i = 0;
             i < implementation_count;
             ++i) {
            printf(
                "%s,%zu,%u,%.9f,%.3f,%.3f,%.3f\n",
                implementations[i].name,
                DATA_SIZE,
                SAMPLE_COUNT,
                implementations[i].median_seconds,
                implementations[i].mib_per_second,
                implementations[i].ns_per_block,
                implementations[i].speedup
            );
        }
    } else {
        printf(
            "========================================================\n"
        );

        printf(
            " AES-128 software and AES-NI benchmark\n"
        );

        printf(
            "========================================================\n"
        );

        printf(
            "Data per sample : %.2f MiB\n",
            (double)DATA_SIZE /
            (1024.0 * 1024.0)
        );

        printf(
            "Samples         : %u\n",
            SAMPLE_COUNT
        );

        printf(
            "Warm-up runs    : %u\n",
            WARMUP_COUNT
        );

        printf(
            "Output check    : PASS\n\n"
        );

        printf(
            "%-17s %15s %16s %13s\n",
            "Implementation",
            "MiB/s",
            "ns/block",
            "Speedup"
        );

        for (size_t i = 0;
             i < implementation_count;
             ++i) {
            printf(
                "%-17s %15.3f %16.3f %12.3fx\n",
                implementations[i].name,
                implementations[i].mib_per_second,
                implementations[i].ns_per_block,
                implementations[i].speedup
            );
        }

        printf(
            "\nChecksum        : %02x\n",
            benchmark_sink
        );
    }

    free(input);
    free(reference_output);
    free(temporary_output);

    return EXIT_SUCCESS;
}
