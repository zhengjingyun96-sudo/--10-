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
    ((size_t)16U * 1024U * 1024U)

#define SAMPLE_COUNT 7U
#define WARMUP_COUNT 2U

typedef int (*xts_function)(
    const void *context,
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

typedef struct {
    const char *name;
    xts_function function;
    const void *context;
} xts_implementation;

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
        UINT64_C(0x243f6a8885a308d3);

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

static int xts_ref_encrypt_wrapper(
    const void *context,
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_xts_ref_encrypt(
        (const aes128_xts_ref_ctx *)context,
        tweak,
        input,
        output,
        length
    );
}

static int xts_ref_decrypt_wrapper(
    const void *context,
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_xts_ref_decrypt(
        (const aes128_xts_ref_ctx *)context,
        tweak,
        input,
        output,
        length
    );
}

static int xts_aesni_encrypt_wrapper(
    const void *context,
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_xts_aesni_encrypt(
        (const aes128_xts_aesni_ctx *)context,
        tweak,
        input,
        output,
        length
    );
}

static int xts_aesni_decrypt_wrapper(
    const void *context,
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    return aes128_xts_aesni_decrypt(
        (const aes128_xts_aesni_ctx *)context,
        tweak,
        input,
        output,
        length
    );
}

static benchmark_result benchmark_one(
    const xts_implementation *implementation,
    const uint8_t tweak[16],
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
                    tweak,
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
                    tweak,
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

static int verify_output(
    const xts_implementation *implementation,
    const uint8_t tweak[16],
    const uint8_t *input,
    const uint8_t *expected,
    uint8_t *candidate,
    size_t message_size
)
{
    if (implementation->function(
            implementation->context,
            tweak,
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
            expected,
            message_size
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] Verification mismatch: %s, "
            "size %zu\n",
            implementation->name,
            message_size
        );

        return -1;
    }

    return 0;
}

static void print_result_header(
    const char *operation,
    size_t message_size,
    size_t calls
)
{
    printf(
        "\n========================================\n"
    );

    printf(
        "XTS operation   : %s\n",
        operation
    );

    printf(
        "Message size    : %zu bytes\n",
        message_size
    );

    printf(
        "Calls/sample    : %zu\n",
        calls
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
            "[SKIP] AES-NI is unavailable.\n"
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

    static const uint8_t combined_key[32] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f,

        0x10,0x11,0x12,0x13,
        0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,
        0x1c,0x1d,0x1e,0x1f
    };

    static const uint8_t tweak[16] = {
        0x01,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00
    };

    uint8_t *plaintext =
        aligned_alloc(64, MAX_DATA_SIZE);

    uint8_t *ciphertext =
        aligned_alloc(64, MAX_DATA_SIZE);

    uint8_t *candidate =
        aligned_alloc(64, MAX_DATA_SIZE);

    uint8_t *recovered =
        aligned_alloc(64, MAX_DATA_SIZE);

    if (plaintext == NULL ||
        ciphertext == NULL ||
        candidate == NULL ||
        recovered == NULL) {
        fprintf(
            stderr,
            "[FAIL] Memory allocation failed.\n"
        );

        free(plaintext);
        free(ciphertext);
        free(candidate);
        free(recovered);

        return EXIT_FAILURE;
    }

    fill_test_data(
        plaintext,
        MAX_DATA_SIZE
    );

    aes128_xts_ref_ctx ref_ctx;
    aes128_xts_aesni_ctx aesni_ctx;

    if (aes128_xts_ref_setkey(
            &ref_ctx,
            combined_key
        ) != 0 ||
        aes128_xts_aesni_setkey(
            &aesni_ctx,
            combined_key
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] XTS key setup failed.\n"
        );

        free(plaintext);
        free(ciphertext);
        free(candidate);
        free(recovered);

        return EXIT_FAILURE;
    }

    const xts_implementation encryptions[] = {
        {
            "XTS-REF-ENC",
            xts_ref_encrypt_wrapper,
            &ref_ctx
        },
        {
            "XTS-AESNI-ENC",
            xts_aesni_encrypt_wrapper,
            &aesni_ctx
        }
    };

    const xts_implementation decryptions[] = {
        {
            "XTS-REF-DEC",
            xts_ref_decrypt_wrapper,
            &ref_ctx
        },
        {
            "XTS-AESNI-DEC",
            xts_aesni_decrypt_wrapper,
            &aesni_ctx
        }
    };

    if (csv_mode) {
        printf(
            "operation,implementation,message_bytes,"
            "calls_per_sample,samples,median_seconds,"
            "mib_per_second,ns_per_call,ns_per_byte,"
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

        /*
         * 生成基础版本密文。
         */
        if (aes128_xts_ref_encrypt(
                &ref_ctx,
                tweak,
                plaintext,
                ciphertext,
                message_size
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] Reference encryption failed.\n"
            );

            return EXIT_FAILURE;
        }

        /*
         * AES-NI 加密必须与基础版本完全一致。
         */
        if (verify_output(
                &encryptions[1],
                tweak,
                plaintext,
                ciphertext,
                candidate,
                message_size
            ) != 0) {
            return EXIT_FAILURE;
        }

        /*
         * 两个解密版本都必须恢复原文。
         */
        for (size_t i = 0; i < 2U; ++i) {
            if (verify_output(
                    &decryptions[i],
                    tweak,
                    ciphertext,
                    plaintext,
                    recovered,
                    message_size
                ) != 0) {
                return EXIT_FAILURE;
            }
        }

        benchmark_result encryption_results[2];
        benchmark_result decryption_results[2];

        for (size_t i = 0; i < 2U; ++i) {
            encryption_results[i] =
                benchmark_one(
                    &encryptions[i],
                    tweak,
                    plaintext,
                    candidate,
                    message_size
                );

            decryption_results[i] =
                benchmark_one(
                    &decryptions[i],
                    tweak,
                    ciphertext,
                    recovered,
                    message_size
                );
        }

        const double encryption_reference_time =
            encryption_results[0].median_seconds;

        const double decryption_reference_time =
            decryption_results[0].median_seconds;

        if (!csv_mode) {
            print_result_header(
                "ENCRYPT",
                message_size,
                calculate_calls(message_size)
            );
        }

        for (size_t i = 0; i < 2U; ++i) {
            const double speedup =
                encryption_reference_time /
                encryption_results[i].median_seconds;

            if (csv_mode) {
                printf(
                    "encrypt,%s,%zu,%zu,%u,%.9f,"
                    "%.3f,%.3f,%.6f,%.3f\n",
                    encryptions[i].name,
                    message_size,
                    calculate_calls(message_size),
                    SAMPLE_COUNT,
                    encryption_results[i].median_seconds,
                    encryption_results[i].mib_per_second,
                    encryption_results[i].ns_per_call,
                    encryption_results[i].ns_per_byte,
                    speedup
                );
            } else {
                printf(
                    "%-18s %14.3f %14.3f "
                    "%14.6f %10.3fx\n",
                    encryptions[i].name,
                    encryption_results[i].mib_per_second,
                    encryption_results[i].ns_per_call,
                    encryption_results[i].ns_per_byte,
                    speedup
                );
            }
        }

        if (!csv_mode) {
            print_result_header(
                "DECRYPT",
                message_size,
                calculate_calls(message_size)
            );
        }

        for (size_t i = 0; i < 2U; ++i) {
            const double speedup =
                decryption_reference_time /
                decryption_results[i].median_seconds;

            if (csv_mode) {
                printf(
                    "decrypt,%s,%zu,%zu,%u,%.9f,"
                    "%.3f,%.3f,%.6f,%.3f\n",
                    decryptions[i].name,
                    message_size,
                    calculate_calls(message_size),
                    SAMPLE_COUNT,
                    decryption_results[i].median_seconds,
                    decryption_results[i].mib_per_second,
                    decryption_results[i].ns_per_call,
                    decryption_results[i].ns_per_byte,
                    speedup
                );
            } else {
                printf(
                    "%-18s %14.3f %14.3f "
                    "%14.6f %10.3fx\n",
                    decryptions[i].name,
                    decryption_results[i].mib_per_second,
                    decryption_results[i].ns_per_call,
                    decryption_results[i].ns_per_byte,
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

    free(plaintext);
    free(ciphertext);
    free(candidate);
    free(recovered);

    return EXIT_SUCCESS;
}
