#include "sm3.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NEON_LANES        4U
#define MAX_TEST_LENGTH   4096U
#define RANDOM_TEST_COUNT 1000U

static uint64_t random_state =
    UINT64_C(0xbb67ae8584caa73b);

static uint64_t next_random_u64(void)
{
    uint64_t value = random_state;

    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;

    random_state = value;
    return value;
}

static void fill_random(
    uint8_t *buffer,
    size_t length
)
{
    for (size_t i = 0U;
         i < length;
         ++i) {
        buffer[i] =
            (uint8_t)next_random_u64();
    }
}

static void print_digest(
    const char *label,
    const uint8_t digest[SM3_DIGEST_SIZE]
)
{
    printf("%-18s", label);

    for (size_t i = 0U;
         i < SM3_DIGEST_SIZE;
         ++i) {
        printf("%02x", digest[i]);
    }

    putchar('\n');
}

static int known_vector_test(void)
{
    static const uint8_t abc[3] = {
        'a', 'b', 'c'
    };

    static const uint8_t expected[SM3_DIGEST_SIZE] = {
        0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,
        0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,
        0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,
        0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
    };

    const uint8_t *messages[NEON_LANES];
    uint8_t digests[NEON_LANES][SM3_DIGEST_SIZE];

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        messages[lane] = abc;
    }

    if (sm3_hash_x4_neon(
            messages,
            sizeof(abc),
            digests
        ) != 0) {
        printf("[FAIL] NEON abc call failed.\n");
        return 1;
    }

    print_digest("Expected:", expected);
    print_digest("NEON lane 0:", digests[0]);

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        if (memcmp(
                digests[lane],
                expected,
                SM3_DIGEST_SIZE
            ) != 0) {
            printf(
                "[FAIL] NEON abc mismatch at lane %zu.\n",
                lane
            );

            return 1;
        }
    }

    printf("[PASS] NEON-X4 abc standard vector.\n");
    return 0;
}

static int empty_message_test(void)
{
    static const uint8_t expected[SM3_DIGEST_SIZE] = {
        0x1a,0xb2,0x1d,0x83,0x55,0xcf,0xa1,0x7f,
        0x8e,0x61,0x19,0x48,0x31,0xe8,0x1a,0x8f,
        0x22,0xbe,0xc8,0xc7,0x28,0xfe,0xfb,0x74,
        0x7e,0xd0,0x35,0xeb,0x50,0x82,0xaa,0x2b
    };

    const uint8_t *messages[NEON_LANES] = {
        NULL, NULL, NULL, NULL
    };

    uint8_t digests[NEON_LANES][SM3_DIGEST_SIZE];

    if (sm3_hash_x4_neon(
            messages,
            0U,
            digests
        ) != 0) {
        printf("[FAIL] NEON empty-message call failed.\n");
        return 1;
    }

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        if (memcmp(
                digests[lane],
                expected,
                SM3_DIGEST_SIZE
            ) != 0) {
            printf(
                "[FAIL] NEON empty-message mismatch "
                "at lane %zu.\n",
                lane
            );

            return 1;
        }
    }

    printf("[PASS] NEON-X4 empty-message vector.\n");
    return 0;
}

static int compare_batch(
    uint8_t storage[NEON_LANES][MAX_TEST_LENGTH],
    size_t length
)
{
    const uint8_t *messages[NEON_LANES];

    uint8_t neon_digests
        [NEON_LANES][SM3_DIGEST_SIZE];

    uint8_t scalar_digest[SM3_DIGEST_SIZE];

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        messages[lane] = storage[lane];
    }

    if (sm3_hash_x4_neon(
            messages,
            length,
            neon_digests
        ) != 0) {
        printf(
            "[FAIL] NEON batch call failed, length %zu.\n",
            length
        );

        return 1;
    }

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        if (sm3_hash(
                storage[lane],
                length,
                scalar_digest
            ) != 0) {
            printf(
                "[FAIL] Scalar call failed, lane %zu, "
                "length %zu.\n",
                lane,
                length
            );

            return 1;
        }

        if (memcmp(
                neon_digests[lane],
                scalar_digest,
                SM3_DIGEST_SIZE
            ) != 0) {
            printf(
                "[FAIL] NEON differential mismatch, "
                "lane %zu, length %zu.\n",
                lane,
                length
            );

            print_digest(
                "NEON:",
                neon_digests[lane]
            );

            print_digest(
                "Scalar:",
                scalar_digest
            );

            return 1;
        }
    }

    return 0;
}

static int boundary_length_tests(void)
{
    static const size_t lengths[] = {
        0U,1U,2U,3U,
        15U,16U,17U,
        31U,32U,33U,
        55U,56U,57U,
        63U,64U,65U,
        127U,128U,129U,
        255U,256U,257U,
        511U,512U,513U,
        1023U,1024U,
        2048U,4096U
    };

    static uint8_t storage
        [NEON_LANES][MAX_TEST_LENGTH];

    for (size_t index = 0U;
         index <
         sizeof(lengths) / sizeof(lengths[0]);
         ++index) {
        const size_t length =
            lengths[index];

        for (size_t lane = 0U;
             lane < NEON_LANES;
             ++lane) {
            fill_random(
                storage[lane],
                length
            );
        }

        if (compare_batch(
                storage,
                length
            ) != 0) {
            printf(
                "[FAIL] NEON boundary test at %zu bytes.\n",
                length
            );

            return 1;
        }
    }

    printf(
        "[PASS] %zu NEON boundary-length batches passed.\n",
        sizeof(lengths) / sizeof(lengths[0])
    );

    return 0;
}

static int random_differential_tests(void)
{
    static uint8_t storage
        [NEON_LANES][MAX_TEST_LENGTH];

    for (unsigned test = 0U;
         test < RANDOM_TEST_COUNT;
         ++test) {
        const size_t length =
            (size_t)(
                next_random_u64() %
                (MAX_TEST_LENGTH + 1U)
            );

        for (size_t lane = 0U;
             lane < NEON_LANES;
             ++lane) {
            fill_random(
                storage[lane],
                length
            );
        }

        if (compare_batch(
                storage,
                length
            ) != 0) {
            printf(
                "[FAIL] Random NEON test %u, length %zu.\n",
                test,
                length
            );

            return 1;
        }
    }

    printf(
        "[PASS] %u NEON-X4 random differential "
        "batches passed.\n",
        RANDOM_TEST_COUNT
    );

    return 0;
}

static int distinct_lane_test(void)
{
    static uint8_t storage
        [NEON_LANES][MAX_TEST_LENGTH];

    const uint8_t *messages[NEON_LANES];

    uint8_t digests
        [NEON_LANES][SM3_DIGEST_SIZE];

    const size_t length = 256U;

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        memset(
            storage[lane],
            (int)(lane + 1U),
            length
        );

        messages[lane] =
            storage[lane];
    }

    if (sm3_hash_x4_neon(
            messages,
            length,
            digests
        ) != 0) {
        return 1;
    }

    for (size_t left = 0U;
         left < NEON_LANES;
         ++left) {
        for (size_t right = left + 1U;
             right < NEON_LANES;
             ++right) {
            if (memcmp(
                    digests[left],
                    digests[right],
                    SM3_DIGEST_SIZE
                ) == 0) {
                printf(
                    "[FAIL] NEON lanes %zu and %zu "
                    "produced equal digests.\n",
                    left,
                    right
                );

                return 1;
            }
        }
    }

    printf("[PASS] NEON lane separation test.\n");
    return 0;
}

static int invalid_parameter_tests(void)
{
    uint8_t storage[NEON_LANES][1] = {{0}};

    const uint8_t *messages[NEON_LANES];

    uint8_t digests
        [NEON_LANES][SM3_DIGEST_SIZE];

    for (size_t lane = 0U;
         lane < NEON_LANES;
         ++lane) {
        messages[lane] = storage[lane];
    }

    if (sm3_hash_x4_neon(
            NULL,
            0U,
            digests
        ) != -1) {
        printf("[FAIL] NEON accepted NULL message array.\n");
        return 1;
    }

    if (sm3_hash_x4_neon(
            messages,
            1U,
            NULL
        ) != -1) {
        printf("[FAIL] NEON accepted NULL digest array.\n");
        return 1;
    }

    messages[3] = NULL;

    if (sm3_hash_x4_neon(
            messages,
            1U,
            digests
        ) != -1) {
        printf("[FAIL] NEON accepted NULL active lane.\n");
        return 1;
    }

    printf("[PASS] NEON invalid-parameter tests.\n");
    return 0;
}

int main(void)
{
int failures = 0;

    printf("========================================\n");
    printf(" SM3 NEON four-message implementation\n");
    printf("========================================\n");

    failures += known_vector_test();
    failures += empty_message_test();
    failures += boundary_length_tests();
    failures += random_differential_tests();
    failures += distinct_lane_test();
    failures += invalid_parameter_tests();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All SM3 NEON-X4 tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d NEON test group(s) failed.\n",
        failures
    );

    return 1;
}
