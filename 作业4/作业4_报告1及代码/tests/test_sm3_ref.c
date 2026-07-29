#include "sm3.h"

#include <openssl/evp.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_RANDOM_LENGTH 4096U
#define RANDOM_TEST_COUNT 1000U

static uint64_t random_state =
    UINT64_C(0x6a09e667f3bcc909);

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
    for (size_t i = 0; i < length; ++i) {
        buffer[i] =
            (uint8_t)next_random_u64();
    }
}

static int hex_character_value(
    char character
)
{
    if (character >= '0' &&
        character <= '9') {
        return character - '0';
    }

    if (character >= 'a' &&
        character <= 'f') {
        return character - 'a' + 10;
    }

    if (character >= 'A' &&
        character <= 'F') {
        return character - 'A' + 10;
    }

    return -1;
}

static int parse_hex_digest(
    const char *hex,
    uint8_t digest[SM3_DIGEST_SIZE]
)
{
    if (strlen(hex) !=
        SM3_DIGEST_SIZE * 2U) {
        return -1;
    }

    for (size_t i = 0;
         i < SM3_DIGEST_SIZE;
         ++i) {
        const int high =
            hex_character_value(hex[i * 2U]);

        const int low =
            hex_character_value(
                hex[i * 2U + 1U]
            );

        if (high < 0 || low < 0) {
            return -1;
        }

        digest[i] =
            (uint8_t)(
                ((unsigned)high << 4) |
                (unsigned)low
            );
    }

    return 0;
}

static void print_digest(
    const char *label,
    const uint8_t digest[SM3_DIGEST_SIZE]
)
{
    printf("%-20s", label);

    for (size_t i = 0;
         i < SM3_DIGEST_SIZE;
         ++i) {
        printf("%02x", digest[i]);
    }

    putchar('\n');
}

static int openssl_sm3(
    const uint8_t *message,
    size_t length,
    uint8_t digest[SM3_DIGEST_SIZE]
)
{
    unsigned int digest_length = 0U;

    if (EVP_Digest(
            message,
            length,
            digest,
            &digest_length,
            EVP_sm3(),
            NULL
        ) != 1) {
        return -1;
    }

    if (digest_length !=
        SM3_DIGEST_SIZE) {
        return -1;
    }

    return 0;
}

static int test_known_vector(
    const char *name,
    const uint8_t *message,
    size_t length,
    const char *expected_hex
)
{
    uint8_t expected[SM3_DIGEST_SIZE];
    uint8_t actual[SM3_DIGEST_SIZE];
    uint8_t openssl_digest[SM3_DIGEST_SIZE];

    if (parse_hex_digest(
            expected_hex,
            expected
        ) != 0) {
        printf(
            "[FAIL] Invalid expected digest: %s\n",
            name
        );

        return 1;
    }

    if (sm3_hash(
            message,
            length,
            actual
        ) != 0 ||
        openssl_sm3(
            message,
            length,
            openssl_digest
        ) != 0) {
        printf(
            "[FAIL] Hash call failed: %s\n",
            name
        );

        return 1;
    }

    printf("\nVector: %s\n", name);
    print_digest("Expected:", expected);
    print_digest("SM3-REF:", actual);
    print_digest("OpenSSL:", openssl_digest);

    if (memcmp(
            actual,
            expected,
            SM3_DIGEST_SIZE
        ) != 0 ||
        memcmp(
            openssl_digest,
            expected,
            SM3_DIGEST_SIZE
        ) != 0) {
        printf(
            "[FAIL] Known vector mismatch: %s\n",
            name
        );

        return 1;
    }

    printf("[PASS] %s\n", name);
    return 0;
}

static int streaming_test(
    const uint8_t *message,
    size_t length
)
{
    uint8_t one_shot[SM3_DIGEST_SIZE];
    uint8_t streaming[SM3_DIGEST_SIZE];

    if (sm3_hash(
            message,
            length,
            one_shot
        ) != 0) {
        return 1;
    }

    sm3_ctx ctx;

    if (sm3_init(&ctx) != 0) {
        return 1;
    }

    size_t offset = 0U;
    size_t chunk = 1U;

    while (offset < length) {
        size_t current =
            chunk;

        if (current >
            length - offset) {
            current =
                length - offset;
        }

        if (sm3_update(
                &ctx,
                &message[offset],
                current
            ) != 0) {
            return 1;
        }

        offset += current;
        chunk = chunk % 31U + 1U;
    }

    if (sm3_final(
            &ctx,
            streaming
        ) != 0) {
        return 1;
    }

    if (memcmp(
            one_shot,
            streaming,
            SM3_DIGEST_SIZE
        ) != 0) {
        return 1;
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
        1023U,1024U
    };

    uint8_t message[1024];
    uint8_t actual[SM3_DIGEST_SIZE];
    uint8_t expected[SM3_DIGEST_SIZE];

    fill_random(
        message,
        sizeof(message)
    );

    for (size_t i = 0;
         i <
         sizeof(lengths) /
         sizeof(lengths[0]);
         ++i) {
        const size_t length =
            lengths[i];

        if (sm3_hash(
                message,
                length,
                actual
            ) != 0 ||
            openssl_sm3(
                message,
                length,
                expected
            ) != 0 ||
            memcmp(
                actual,
                expected,
                SM3_DIGEST_SIZE
            ) != 0 ||
            streaming_test(
                message,
                length
            ) != 0) {
            printf(
                "[FAIL] Boundary length test: %zu\n",
                length
            );

            return 1;
        }
    }

    printf(
        "[PASS] %zu boundary length tests passed.\n",
        sizeof(lengths) /
        sizeof(lengths[0])
    );

    return 0;
}

static int random_differential_tests(void)
{
    uint8_t message[MAX_RANDOM_LENGTH];
    uint8_t actual[SM3_DIGEST_SIZE];
    uint8_t expected[SM3_DIGEST_SIZE];

    for (unsigned test = 0U;
         test < RANDOM_TEST_COUNT;
         ++test) {
        const size_t length =
            (size_t)(
                next_random_u64() %
                (MAX_RANDOM_LENGTH + 1U)
            );

        fill_random(
            message,
            length
        );

        if (sm3_hash(
                message,
                length,
                actual
            ) != 0 ||
            openssl_sm3(
                message,
                length,
                expected
            ) != 0) {
            printf(
                "[FAIL] Random hash call: test %u\n",
                test
            );

            return 1;
        }

        if (memcmp(
                actual,
                expected,
                SM3_DIGEST_SIZE
            ) != 0) {
            printf(
                "[FAIL] Random differential mismatch: "
                "test %u, length %zu\n",
                test,
                length
            );

            print_digest("SM3-REF:", actual);
            print_digest("OpenSSL:", expected);

            return 1;
        }

        if (streaming_test(
                message,
                length
            ) != 0) {
            printf(
                "[FAIL] Random streaming mismatch: "
                "test %u, length %zu\n",
                test,
                length
            );

            return 1;
        }
    }

    printf(
        "[PASS] %u random OpenSSL differential tests passed.\n",
        RANDOM_TEST_COUNT
    );

    return 0;
}

static int invalid_parameter_tests(void)
{
    uint8_t digest[SM3_DIGEST_SIZE];
    sm3_ctx ctx;

    if (sm3_init(NULL) != -1) {
        return 1;
    }

    if (sm3_init(&ctx) != 0) {
        return 1;
    }

    if (sm3_update(
            NULL,
            NULL,
            0U
        ) != -1) {
        return 1;
    }

    if (sm3_update(
            &ctx,
            NULL,
            1U
        ) != -1) {
        return 1;
    }

    if (sm3_final(
            NULL,
            digest
        ) != -1) {
        return 1;
    }

    if (sm3_final(
            &ctx,
            NULL
        ) != -1) {
        return 1;
    }

    if (sm3_hash(
            NULL,
            1U,
            digest
        ) != -1) {
        return 1;
    }

    if (sm3_hash(
            NULL,
            0U,
            digest
        ) != 0) {
        return 1;
    }

    printf("[PASS] Invalid parameter tests passed.\n");
    return 0;
}

int main(void)
{
    int failures = 0;

    static const uint8_t abc[] = {
        'a','b','c'
    };

    uint8_t repeated_abcd[64];

    for (size_t i = 0;
         i < sizeof(repeated_abcd);
         i += 4U) {
        repeated_abcd[i + 0U] = 'a';
        repeated_abcd[i + 1U] = 'b';
        repeated_abcd[i + 2U] = 'c';
        repeated_abcd[i + 3U] = 'd';
    }

    printf("========================================\n");
    printf(" SM3 scalar reference implementation\n");
    printf("========================================\n");

    failures += test_known_vector(
        "empty string",
        NULL,
        0U,
        "1ab21d8355cfa17f8e61194831e81a8f"
        "22bec8c728fefb747ed035eb5082aa2b"
    );

    failures += test_known_vector(
        "abc",
        abc,
        sizeof(abc),
        "66c7f0f462eeedd9d1f2d46bdc10e4e"
        "24167c4875cf2f7a2297da02b8f4ba8e0"
    );

    failures += test_known_vector(
        "abcd repeated 16 times",
        repeated_abcd,
        sizeof(repeated_abcd),
        "debe9ff92275b8a138604889c18e5a4d"
        "6fdb70e5387e5765293dcba39c0c5732"
    );

    failures += boundary_length_tests();
    failures += random_differential_tests();
    failures += invalid_parameter_tests();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All scalar SM3 tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d scalar SM3 test group(s) failed.\n",
        failures
    );

    return 1;
}
