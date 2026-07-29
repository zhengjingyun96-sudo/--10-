#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t rng_state =
    UINT64_C(0x510e527fade682d1);

static uint64_t next_random_u64(void)
{
    uint64_t value = rng_state;

    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;

    rng_state = value;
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

static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t length
)
{
    printf("%-22s", label);

    for (size_t i = 0; i < length; ++i) {
        printf("%02x", data[i]);
    }

    putchar('\n');
}

static void xor_block(
    uint8_t output[16],
    const uint8_t input[16]
)
{
    for (size_t i = 0; i < 16; ++i) {
        output[i] ^=
            input[i];
    }
}

/*
 * 与基础 GCM 完全相同的规范 GHASH 乘法。
 */
static void shift_right_one(
    uint8_t value[16]
)
{
    const uint8_t least_significant_bit =
        (uint8_t)(value[15] & 1U);

    uint8_t carry = 0;

    for (size_t i = 0; i < 16; ++i) {
        const uint8_t next_carry =
            (uint8_t)(value[i] & 1U);

        value[i] =
            (uint8_t)(
                (value[i] >> 1) |
                (uint8_t)(carry << 7)
            );

        carry = next_carry;
    }

    if (least_significant_bit != 0U) {
        value[0] ^= 0xe1U;
    }
}

static void ghash_multiply_reference(
    const uint8_t x[16],
    const uint8_t h[16],
    uint8_t output[16]
)
{
    uint8_t z[16] = {0};
    uint8_t v[16];

    memcpy(v, h, sizeof(v));

    for (size_t bit_index = 0;
         bit_index < 128U;
         ++bit_index) {
        const size_t byte_index =
            bit_index / 8U;

        const unsigned bit_in_byte =
            7U -
            (unsigned)(bit_index % 8U);

        if (
            (
                (
                    x[byte_index] >>
                    bit_in_byte
                ) &
                1U
            ) != 0U
        ) {
            xor_block(z, v);
        }

        shift_right_one(v);
    }

    memcpy(output, z, 16);
}

static int known_vector_test(void)
{
    /*
     * AES-GCM 零密钥单分组测试中的 H 和 C。
     *
     * H = AES_K(0^128)
     */
    static const uint8_t h[16] = {
        0x66,0xe9,0x4b,0xd4,
        0xef,0x8a,0x2c,0x3b,
        0x88,0x4c,0xfa,0x59,
        0xca,0x34,0x2b,0x2e
    };

    static const uint8_t x[16] = {
        0x03,0x88,0xda,0xce,
        0x60,0xb6,0xa3,0x92,
        0xf3,0x28,0xc2,0xb9,
        0x71,0xb2,0xfe,0x78
    };

    static const uint8_t expected[16] = {
        0x5e,0x2e,0xc7,0x46,
        0x91,0x70,0x62,0x88,
        0x2c,0x85,0xb0,0x68,
        0x53,0x53,0xde,0xb7
    };

    uint8_t reference[16];
    uint8_t pclmul[16];

    ghash_multiply_reference(
        x,
        h,
        reference
    );

    aes128_ghash_pclmul_multiply_test(
        x,
        h,
        pclmul
    );

    print_hex("Expected:", expected, 16);
    print_hex("Reference:", reference, 16);
    print_hex("PCLMUL:", pclmul, 16);

    if (memcmp(
            reference,
            expected,
            16
        ) != 0) {
        printf(
            "[FAIL] Local reference known vector\n"
        );

        return 1;
    }

    if (memcmp(
            pclmul,
            expected,
            16
        ) != 0) {
        printf(
            "[FAIL] PCLMUL known multiply vector\n"
        );

        return 1;
    }

    printf(
        "[PASS] GHASH known multiply vector\n"
    );

    return 0;
}

static int random_differential_test(void)
{
    enum {
        TEST_COUNT = 10000
    };

    for (unsigned test = 0;
         test < TEST_COUNT;
         ++test) {
        uint8_t x[16];
        uint8_t h[16];

        uint8_t reference[16];
        uint8_t pclmul[16];

        fill_random(x, sizeof(x));
        fill_random(h, sizeof(h));

        ghash_multiply_reference(
            x,
            h,
            reference
        );

        aes128_ghash_pclmul_multiply_test(
            x,
            h,
            pclmul
        );

        if (memcmp(
                reference,
                pclmul,
                16
            ) != 0) {
            printf(
                "[FAIL] GHASH multiply mismatch "
                "at test %u\n",
                test
            );

            print_hex("X:", x, 16);
            print_hex("H:", h, 16);
            print_hex("Reference:", reference, 16);
            print_hex("PCLMUL:", pclmul, 16);

            return 1;
        }
    }

    printf(
        "[PASS] %d direct GHASH differential "
        "tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("pclmul")) {
        printf(
            "[SKIP] PCLMULQDQ is unavailable.\n"
        );

        return 77;
    }
#endif

    int failures = 0;

    printf(
        "========================================\n"
    );

    printf(
        " Direct GHASH PCLMUL multiplication test\n"
    );

    printf(
        "========================================\n"
    );

    failures += known_vector_test();
    failures += random_differential_test();

    printf(
        "----------------------------------------\n"
    );

    if (failures == 0) {
        printf(
            "[PASS] All direct GHASH tests passed.\n"
        );

        return 0;
    }

    printf(
        "[FAIL] %d direct GHASH test group(s) failed.\n",
        failures
    );

    return 1;
}
