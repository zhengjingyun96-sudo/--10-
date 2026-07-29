#define _POSIX_C_SOURCE 200809L

#include "sm3.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_MESSAGE_COUNT 16U
#define BENCH_MAX_LENGTH    16384U
#define BENCH_REPEAT_COUNT  5U
#define BENCH_TARGET_BYTES  UINT64_C(33554432)

#ifndef CLOCK_MONOTONIC_RAW
#define CLOCK_MONOTONIC_RAW CLOCK_MONOTONIC
#endif

typedef uint64_t (*benchmark_function)(
    size_t iterations,
    size_t message_length
);

static uint8_t message_storage
    [BENCH_MESSAGE_COUNT][BENCH_MAX_LENGTH];

static const uint8_t *messages_x16
    [BENCH_MESSAGE_COUNT];

static const uint8_t *messages_x8_first[8];
static const uint8_t *messages_x8_second[8];

static uint8_t digests
    [BENCH_MESSAGE_COUNT][SM3_DIGEST_SIZE];

/*
 * 为两次 AVX2-X8 调用分别提供完整的八路输出空间。
 *
 * 不直接传入 &digests[0] 和 &digests[8]，避免 GCC 将其
 * 视为仅有一个 32 字节子数组而产生 -Wstringop-overflow
 * 静态分析警告。
 */
static uint8_t avx2_digests_first
    [8][SM3_DIGEST_SIZE];

static uint8_t avx2_digests_second
    [8][SM3_DIGEST_SIZE];

static volatile uint64_t checksum_sink = 0U;

static uint64_t random_state =
    UINT64_C(0x3c6ef372fe94f82b);

static uint64_t next_random_u64(void)
{
    uint64_t value = random_state;

    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;

    random_state = value;
    return value;
}

static void prepare_messages(void)
{
    for (size_t lane = 0U;
         lane < BENCH_MESSAGE_COUNT;
         ++lane) {
        for (size_t offset = 0U;
             offset < BENCH_MAX_LENGTH;
             ++offset) {
            message_storage[lane][offset] =
                (uint8_t)(
                    next_random_u64() >> 56
                );
        }

        messages_x16[lane] =
            message_storage[lane];
    }

    for (size_t lane = 0U;
         lane < 8U;
         ++lane) {
        messages_x8_first[lane] =
            message_storage[lane];

        messages_x8_second[lane] =
            message_storage[lane + 8U];
    }
}

static double current_time_seconds(void)
{
    struct timespec timestamp;

    if (clock_gettime(
            CLOCK_MONOTONIC_RAW,
            &timestamp
        ) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }

    return
        (double)timestamp.tv_sec +
        (double)timestamp.tv_nsec /
        1000000000.0;
}

static size_t calculate_iterations(
    size_t message_length
)
{
    const uint64_t bytes_per_iteration =
        (uint64_t)BENCH_MESSAGE_COUNT *
        (uint64_t)message_length;

    uint64_t iterations =
        BENCH_TARGET_BYTES /
        bytes_per_iteration;

    if (iterations < UINT64_C(16)) {
        iterations = UINT64_C(16);
    }

    if (iterations > (uint64_t)SIZE_MAX) {
        iterations = (uint64_t)SIZE_MAX;
    }

    return (size_t)iterations;
}

static uint64_t benchmark_scalar(
    size_t iterations,
    size_t message_length
)
{
    uint64_t checksum = 0U;

    for (size_t iteration = 0U;
         iteration < iterations;
         ++iteration) {
        for (size_t lane = 0U;
             lane < BENCH_MESSAGE_COUNT;
             ++lane) {
            if (sm3_hash(
                    messages_x16[lane],
                    message_length,
                    digests[lane]
                ) != 0) {
                return UINT64_MAX;
            }
        }

        checksum +=
            (uint64_t)digests[
                (iteration + 7U) %
                BENCH_MESSAGE_COUNT
            ][
                iteration %
                SM3_DIGEST_SIZE
            ];
    }

    return checksum;
}

static uint64_t benchmark_avx2(
    size_t iterations,
    size_t message_length
)
{
    uint64_t checksum = 0U;

    for (size_t iteration = 0U;
         iteration < iterations;
         ++iteration) {
        if (sm3_hash_x8_avx2(
                messages_x8_first,
                message_length,
                avx2_digests_first
            ) != 0) {
            return UINT64_MAX;
        }

        if (sm3_hash_x8_avx2(
                messages_x8_second,
                message_length,
                avx2_digests_second
            ) != 0) {
            return UINT64_MAX;
        }

        const size_t selected_lane =
            (iteration + 7U) %
            BENCH_MESSAGE_COUNT;

        const size_t selected_byte =
            iteration %
            SM3_DIGEST_SIZE;

        if (selected_lane < 8U) {
            checksum +=
                (uint64_t)avx2_digests_first[
                    selected_lane
                ][
                    selected_byte
                ];
        } else {
            checksum +=
                (uint64_t)avx2_digests_second[
                    selected_lane - 8U
                ][
                    selected_byte
                ];
        }
    }

    return checksum;
}

static uint64_t benchmark_avx512(
    size_t iterations,
    size_t message_length
)
{
    uint64_t checksum = 0U;

    for (size_t iteration = 0U;
         iteration < iterations;
         ++iteration) {
        if (sm3_hash_x16_avx512(
                messages_x16,
                message_length,
                digests
            ) != 0) {
            return UINT64_MAX;
        }

        checksum +=
            (uint64_t)digests[
                (iteration + 7U) %
                BENCH_MESSAGE_COUNT
            ][
                iteration %
                SM3_DIGEST_SIZE
            ];
    }

    return checksum;
}

static void sort_samples(
    double samples[BENCH_REPEAT_COUNT]
)
{
    for (size_t i = 1U;
         i < BENCH_REPEAT_COUNT;
         ++i) {
        const double value = samples[i];
        size_t position = i;

        while (position > 0U &&
               samples[position - 1U] > value) {
            samples[position] =
                samples[position - 1U];

            --position;
        }

        samples[position] = value;
    }
}

static double measure_benchmark(
    benchmark_function function,
    size_t iterations,
    size_t message_length
)
{
    double samples[BENCH_REPEAT_COUNT];

    size_t warmup_iterations =
        iterations / 20U;

    if (warmup_iterations < 2U) {
        warmup_iterations = 2U;
    }

    checksum_sink ^=
        function(
            warmup_iterations,
            message_length
        );

    for (size_t repeat = 0U;
         repeat < BENCH_REPEAT_COUNT;
         ++repeat) {
        const double start =
            current_time_seconds();

        const uint64_t checksum =
            function(
                iterations,
                message_length
            );

        const double finish =
            current_time_seconds();

        if (checksum == UINT64_MAX) {
            fprintf(
                stderr,
                "Benchmark function failed.\n"
            );

            exit(EXIT_FAILURE);
        }

        checksum_sink ^= checksum;
        samples[repeat] = finish - start;
    }

    sort_samples(samples);

    return samples[
        BENCH_REPEAT_COUNT / 2U
    ];
}

static double calculate_throughput(
    size_t iterations,
    size_t message_length,
    double seconds
)
{
    const double total_bytes =
        (double)iterations *
        (double)BENCH_MESSAGE_COUNT *
        (double)message_length;

    return
        total_bytes /
        (1024.0 * 1024.0) /
        seconds;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    const int has_avx2 =
        __builtin_cpu_supports("avx2") != 0;

    const int has_avx512 =
        __builtin_cpu_supports("avx512f") != 0;
#else
    const int has_avx2 = 0;
    const int has_avx512 = 0;
#endif

    static const size_t message_lengths[] = {
        64U,
        256U,
        1024U,
        4096U,
        16384U
    };

    prepare_messages();

    printf(
        "implementation,message_bytes,iterations,"
        "median_seconds,mib_per_second,speedup_vs_ref\n"
    );

    for (size_t index = 0U;
         index <
         sizeof(message_lengths) /
         sizeof(message_lengths[0]);
         ++index) {
        const size_t length =
            message_lengths[index];

        const size_t iterations =
            calculate_iterations(length);

        const double scalar_seconds =
            measure_benchmark(
                benchmark_scalar,
                iterations,
                length
            );

        const double scalar_throughput =
            calculate_throughput(
                iterations,
                length,
                scalar_seconds
            );

        printf(
            "REF,%zu,%zu,%.9f,%.3f,1.000\n",
            length,
            iterations,
            scalar_seconds,
            scalar_throughput
        );

        if (has_avx2 != 0) {
            const double avx2_seconds =
                measure_benchmark(
                    benchmark_avx2,
                    iterations,
                    length
                );

            const double avx2_throughput =
                calculate_throughput(
                    iterations,
                    length,
                    avx2_seconds
                );

            printf(
                "AVX2-X8,%zu,%zu,%.9f,%.3f,%.3f\n",
                length,
                iterations,
                avx2_seconds,
                avx2_throughput,
                avx2_throughput /
                scalar_throughput
            );
        }

        if (has_avx512 != 0) {
            const double avx512_seconds =
                measure_benchmark(
                    benchmark_avx512,
                    iterations,
                    length
                );

            const double avx512_throughput =
                calculate_throughput(
                    iterations,
                    length,
                    avx512_seconds
                );

            printf(
                "AVX512-X16,%zu,%zu,%.9f,%.3f,%.3f\n",
                length,
                iterations,
                avx512_seconds,
                avx512_throughput,
                avx512_throughput /
                scalar_throughput
            );
        }
    }

    fprintf(
        stderr,
        "checksum=%llu\n",
        (unsigned long long)checksum_sink
    );

    return 0;
}
