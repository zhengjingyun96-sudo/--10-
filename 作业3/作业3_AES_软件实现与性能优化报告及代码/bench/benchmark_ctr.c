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
    ((size_t)32U * 1024U * 1024U)

#define SAMPLE_COUNT 9U
#define WARMUP_COUNT 2U

typedef int (*ctr_function)(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

typedef struct {
    const char *name;
    ctr_function function;
    const void *context;
} ctr_implementation;

typedef struct {
    double median_seconds;
    double mib_per_second;
    double ns_per_call;
    double ns_per_byte;
} benchmark_result;

static volatile uint8_t benchmark_sink = 0;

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

static int ctr_ref_wrapper(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_ctr_ref_crypt(
        (const aes128_ref_ctx *)context,
        counter,
        input,
        output,
        length
    );
}

static int ctr_ttable_wrapper(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_ctr_ttable_crypt(
        (const aes128_ttable_ctx *)context,
        counter,
        input,
        output,
        length
    );
}

static int ctr_aesni_1way_wrapper(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_ctr_aesni_1way_crypt(
        (const aes128_aesni_ctx *)context,
        counter,
        input,
        output,
        length
    );
}

static int ctr_aesni_4way_wrapper(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_ctr_aesni_4way_crypt(
        (const aes128_aesni_ctx *)context,
        counter,
        input,
        output,
        length
    );
}

static int ctr_aesni_8way_wrapper(
    const void *context,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_ctr_aesni_8way_crypt(
        (const aes128_aesni_ctx *)context,
        counter,
        input,
        output,
        length
    );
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
    const ctr_implementation *implementation,
    const uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t message_size
)
{
    double samples[SAMPLE_COUNT];

    const size_t calls_per_sample =
        calculate_calls(message_size);

    for (unsigned warmup = 0;
         warmup < WARMUP_COUNT;
         ++warmup) {
        for (size_t call = 0;
             call < calls_per_sample;
             ++call) {
            if (implementation->function(
                    implementation->context,
                    counter,
                    input,
                    output,
                    message_size
                ) != 0) {
                fprintf(
                    stderr,
                    "[FAIL] Warm-up failed: %s\n",
                    implementation->name
                );

                exit(EXIT_FAILURE);
            }
        }

        benchmark_sink ^=
            output[
                (size_t)warmup %
                message_size
            ];
    }

    for (unsigned sample = 0;
         sample < SAMPLE_COUNT;
         ++sample) {
        const double start =
            now_seconds();

        for (size_t call = 0;
             call < calls_per_sample;
             ++call) {
            if (implementation->function(
                    implementation->context,
                    counter,
                    input,
                    output,
                    message_size
                ) != 0) {
                fprintf(
                    stderr,
                    "[FAIL] Benchmark failed: %s\n",
                    implementation->name
                );

                exit(EXIT_FAILURE);
            }
        }

        const double end =
            now_seconds();

        samples[sample] =
            end - start;

        benchmark_sink ^=
            output[
                ((size_t)sample * 4093U) %
                message_size
            ];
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
        (double)calls_per_sample;

    result.mib_per_second =
        (total_bytes / (1024.0 * 1024.0)) /
        result.median_seconds;

    result.ns_per_call =
        result.median_seconds *
        1.0e9 /
        (double)calls_per_sample;

    result.ns_per_byte =
        result.median_seconds *
        1.0e9 /
        total_bytes;

    return result;
}

static int verify_implementation(
    const ctr_implementation *implementation,
    const uint8_t counter[16],
    const uint8_t *input,
    const uint8_t *reference,
    uint8_t *candidate,
    size_t message_size
)
{
    if (implementation->function(
            implementation->context,
            counter,
            input,
            candidate,
            message_size
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] Verification call failed: %s\n",
            implementation->name
        );

        return -1;
    }

    if (memcmp(
            candidate,
            reference,
            message_size
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] CTR output mismatch: %s, "
            "message size %zu\n",
            implementation->name,
            message_size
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

    static const uint8_t counter[16] = {
        0xf0,0xf1,0xf2,0xf3,
        0xf4,0xf5,0xf6,0xf7,
        0xf8,0xf9,0xfa,0xfb,
        0xfc,0xfd,0xfe,0xff
    };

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
            "[FAIL] Memory allocation failed.\n"
        );

        free(input);
        free(reference);
        free(candidate);

        return EXIT_FAILURE;
    }

    fill_test_data(
        input,
        MAX_DATA_SIZE
    );

    aes128_ref_ctx ref_ctx;
    aes128_ttable_ctx ttable_ctx;
    aes128_aesni_ctx aesni_ctx;

    if (aes128_ref_setkey(
            &ref_ctx,
            key
        ) != 0 ||
        aes128_ttable_setkey(
            &ttable_ctx,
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
        free(reference);
        free(candidate);

        return EXIT_FAILURE;
    }

    ctr_implementation implementations[] = {
        {
            "CTR-REF",
            ctr_ref_wrapper,
            &ref_ctx
        },
        {
            "CTR-TTABLE",
            ctr_ttable_wrapper,
            &ttable_ctx
        },
        {
            "CTR-AESNI-1WAY",
            ctr_aesni_1way_wrapper,
            &aesni_ctx
        },
        {
            "CTR-AESNI-4WAY",
            ctr_aesni_4way_wrapper,
            &aesni_ctx
        },
        {
            "CTR-AESNI-8WAY",
            ctr_aesni_8way_wrapper,
            &aesni_ctx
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

        if (aes128_ctr_ref_crypt(
                &ref_ctx,
                counter,
                input,
                reference,
                message_size
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] Reference generation failed.\n"
            );

            free(input);
            free(reference);
            free(candidate);

            return EXIT_FAILURE;
        }

        for (size_t i = 1;
             i < implementation_count;
             ++i) {
            if (verify_implementation(
                    &implementations[i],
                    counter,
                    input,
                    reference,
                    candidate,
                    message_size
                ) != 0) {
                free(input);
                free(reference);
                free(candidate);

                return EXIT_FAILURE;
            }
        }

        benchmark_result results[
            sizeof(implementations) /
            sizeof(implementations[0])
        ];

        for (size_t i = 0;
             i < implementation_count;
             ++i) {
            results[i] =
                benchmark_one(
                    &implementations[i],
                    counter,
                    input,
                    candidate,
                    message_size
                );
        }

        const double reference_seconds =
            results[0].median_seconds;

        if (!csv_mode) {
            printf(
                "\n========================================\n"
            );

            printf(
                "CTR message size: %zu bytes\n",
                message_size
            );

            printf(
                "Calls/sample   : %zu\n",
                calculate_calls(message_size)
            );

            printf(
                "Output check   : PASS\n"
            );

            printf(
                "========================================\n"
            );

            printf(
                "%-17s %14s %14s %14s %11s\n",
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
                reference_seconds /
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
                    "%-17s %14.3f %14.3f "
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
