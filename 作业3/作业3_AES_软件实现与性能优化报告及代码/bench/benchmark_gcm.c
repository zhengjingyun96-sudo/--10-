#define _GNU_SOURCE

#include "modes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_DATA_SIZE \
    ((size_t)8U * 1024U * 1024U)

#define TARGET_BYTES_PER_SAMPLE \
    ((size_t)8U * 1024U * 1024U)

#define SAMPLE_COUNT 7U
#define WARMUP_COUNT 2U

typedef int (*gcm_encrypt_function)(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t plaintext_length,
    uint8_t tag[16]
);

typedef struct {
    const char *name;
    gcm_encrypt_function function;
} gcm_implementation;

typedef struct {
    double median_seconds;
    double mib_per_second;
    double ns_per_call;
    double ns_per_byte;
} benchmark_result;

static volatile uint8_t benchmark_sink = 0;

static double now_seconds(void)
{
    struct timespec timestamp;

    if (clock_gettime(
            CLOCK_MONOTONIC_RAW,
            &timestamp
        ) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }

    return (double)timestamp.tv_sec +
           (double)timestamp.tv_nsec * 1.0e-9;
}

static int compare_double(
    const void *left,
    const void *right
)
{
    const double a = *(const double *)left;
    const double b = *(const double *)right;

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

static size_t calculate_calls(
    size_t message_size
)
{
    size_t calls =
        TARGET_BYTES_PER_SAMPLE /
        message_size;

    if (calls == 0U) {
        calls = 1U;
    }

    return calls;
}

static benchmark_result benchmark_one(
    const gcm_implementation *implementation,
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *input,
    uint8_t *output,
    size_t message_size
)
{
    double samples[SAMPLE_COUNT];
    uint8_t tag[16];

    const size_t calls =
        calculate_calls(message_size);

    for (unsigned warmup = 0;
         warmup < WARMUP_COUNT;
         ++warmup) {
        for (size_t call = 0;
             call < calls;
             ++call) {
            if (implementation->function(
                    ctx,
                    iv,
                    aad,
                    aad_length,
                    input,
                    output,
                    message_size,
                    tag
                ) != 0) {
                fprintf(
                    stderr,
                    "[FAIL] GCM warm-up failed: %s\n",
                    implementation->name
                );

                exit(EXIT_FAILURE);
            }
        }

        benchmark_sink ^=
            (uint8_t)(
                output[warmup % message_size] ^
                tag[warmup % 16U]
            );
    }

    for (unsigned sample = 0;
         sample < SAMPLE_COUNT;
         ++sample) {
        const double start =
            now_seconds();

        for (size_t call = 0;
             call < calls;
             ++call) {
            if (implementation->function(
                    ctx,
                    iv,
                    aad,
                    aad_length,
                    input,
                    output,
                    message_size,
                    tag
                ) != 0) {
                fprintf(
                    stderr,
                    "[FAIL] GCM benchmark failed: %s\n",
                    implementation->name
                );

                exit(EXIT_FAILURE);
            }
        }

        const double end =
            now_seconds();

        samples[sample] = end - start;

        benchmark_sink ^=
            (uint8_t)(
                output[
                    ((size_t)sample * 4093U) %
                    message_size
                ] ^
                tag[sample % 16U]
            );
    }

    qsort(
        samples,
        SAMPLE_COUNT,
        sizeof(samples[0]),
        compare_double
    );

    benchmark_result result;

    result.median_seconds =
        samples[SAMPLE_COUNT / 2U];

    const double total_bytes =
        (double)message_size *
        (double)calls;

    result.mib_per_second =
        (total_bytes / (1024.0 * 1024.0)) /
        result.median_seconds;

    result.ns_per_call =
        result.median_seconds *
        1.0e9 /
        (double)calls;

    result.ns_per_byte =
        result.median_seconds *
        1.0e9 /
        total_bytes;

    return result;
}

int main(
    int argc,
    char *argv[]
)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes") ||
        !__builtin_cpu_supports("pclmul")) {
        fprintf(
            stderr,
            "[SKIP] AES-NI or PCLMUL unavailable.\n"
        );

        return 77;
    }
#endif

    const int csv_mode =
        argc >= 2 &&
        strcmp(argv[1], "--csv") == 0;

    static const size_t message_sizes[] = {
        16U,
        64U,
        256U,
        1024U,
        4096U,
        65536U,
        1048576U,
        8388608U
    };

    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f
    };

    static const uint8_t iv[12] = {
        0x10,0x11,0x12,0x13,
        0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b
    };

    uint8_t aad[32];

    uint8_t *input =
        aligned_alloc(64, MAX_DATA_SIZE);

    uint8_t *reference =
        aligned_alloc(64, MAX_DATA_SIZE);

    uint8_t *candidate =
        aligned_alloc(64, MAX_DATA_SIZE);

    if (input == NULL ||
        reference == NULL ||
        candidate == NULL) {
        fprintf(
            stderr,
            "[FAIL] Allocation failed.\n"
        );

        free(input);
        free(reference);
        free(candidate);

        return EXIT_FAILURE;
    }

    fill_test_data(input, MAX_DATA_SIZE);
    fill_test_data(aad, sizeof(aad));

    aes128_aesni_ctx ctx;

    if (aes128_aesni_setkey(
            &ctx,
            key
        ) != 0) {
        fprintf(stderr, "[FAIL] setkey failed.\n");

        free(input);
        free(reference);
        free(candidate);

        return EXIT_FAILURE;
    }

    const gcm_implementation implementations[] = {
        {
            "GCM-REF-GHASH",
            aes128_gcm_ref_encrypt
        },
        {
            "GCM-PCLMUL",
            aes128_gcm_pclmul_encrypt
        }
    };

    const size_t implementation_count =
        sizeof(implementations) /
        sizeof(implementations[0]);

    if (csv_mode) {
        printf(
            "implementation,message_bytes,"
            "calls_per_sample,samples,"
            "median_seconds,mib_per_second,"
            "ns_per_call,ns_per_byte,"
            "speedup_vs_reference\n"
        );
    }

    for (size_t size_index = 0;
         size_index <
         sizeof(message_sizes) /
         sizeof(message_sizes[0]);
         ++size_index) {
        const size_t message_size =
            message_sizes[size_index];

        uint8_t reference_tag[16];
        uint8_t candidate_tag[16];

        if (aes128_gcm_ref_encrypt(
                &ctx,
                iv,
                aad,
                sizeof(aad),
                input,
                reference,
                message_size,
                reference_tag
            ) != 0 ||
            aes128_gcm_pclmul_encrypt(
                &ctx,
                iv,
                aad,
                sizeof(aad),
                input,
                candidate,
                message_size,
                candidate_tag
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] GCM verification call failed.\n"
            );

            free(input);
            free(reference);
            free(candidate);

            return EXIT_FAILURE;
        }

        if (memcmp(
                reference,
                candidate,
                message_size
            ) != 0 ||
            memcmp(
                reference_tag,
                candidate_tag,
                16
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] GCM output mismatch at %zu bytes.\n",
                message_size
            );

            free(input);
            free(reference);
            free(candidate);

            return EXIT_FAILURE;
        }

        benchmark_result results[2];

        for (size_t i = 0;
             i < implementation_count;
             ++i) {
            results[i] =
                benchmark_one(
                    &implementations[i],
                    &ctx,
                    iv,
                    aad,
                    sizeof(aad),
                    input,
                    candidate,
                    message_size
                );
        }

        const double reference_time =
            results[0].median_seconds;

        if (!csv_mode) {
            printf(
                "\n========================================\n"
            );

            printf(
                "GCM message size: %zu bytes\n",
                message_size
            );

            printf(
                "AAD size        : %zu bytes\n",
                sizeof(aad)
            );

            printf(
                "Calls/sample    : %zu\n",
                calculate_calls(message_size)
            );

            printf(
                "Output check    : PASS\n"
            );

            printf(
                "========================================\n"
            );

            printf(
                "%-18s %14s %14s %14s %11s\n",
                "Implementation",
                "MiB/s",
                "ns/call",
                "ns/byte",
                "Speedup"
            );
        }

        for (size_t i = 0;
             i < implementation_count;
             ++i) {
            const double speedup =
                reference_time /
                results[i].median_seconds;

            if (csv_mode) {
                printf(
                    "%s,%zu,%zu,%u,%.9f,"
                    "%.3f,%.3f,%.6f,%.3f\n",
                    implementations[i].name,
                    message_size,
                    calculate_calls(message_size),
                    SAMPLE_COUNT,
                    results[i].median_seconds,
                    results[i].mib_per_second,
                    results[i].ns_per_call,
                    results[i].ns_per_byte,
                    speedup
                );
            } else {
                printf(
                    "%-18s %14.3f %14.3f "
                    "%14.6f %10.3fx\n",
                    implementations[i].name,
                    results[i].mib_per_second,
                    results[i].ns_per_call,
                    results[i].ns_per_byte,
                    speedup
                );
            }
        }
    }

    if (!csv_mode) {
        printf(
            "\nChecksum: %02x\n",
            benchmark_sink
        );
    }

    free(input);
    free(reference);
    free(candidate);

    return EXIT_SUCCESS;
}
