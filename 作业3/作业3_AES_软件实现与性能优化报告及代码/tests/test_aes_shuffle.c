#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t rng_state =
    UINT64_C(0xb524e3a8719fd60c);

static uint64_t next_random_u64(void)
{
    uint64_t x = rng_state;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;

    rng_state = x;
    return x;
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
    printf("%-24s", label);

    for (size_t i = 0; i < length; ++i) {
        printf("%02x", data[i]);
    }

    putchar('\n');
}

static int standard_vector_test(void)
{
    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f
    };

    static const uint8_t plaintext[16] = {
        0x00,0x11,0x22,0x33,
        0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,
        0xcc,0xdd,0xee,0xff
    };

    static const uint8_t expected[16] = {
        0x69,0xc4,0xe0,0xd8,
        0x6a,0x7b,0x04,0x30,
        0xd8,0xcd,0xb7,0x80,
        0x70,0xb4,0xc5,0x5a
    };

    aes128_shuffle_ctx ctx;
    uint8_t output[16];

    if (aes128_shuffle_setkey(
            &ctx,
            key
        ) != 0) {
        fprintf(
            stderr,
            "[FAIL] Shuffle setkey failed.\n"
        );

        return 1;
    }

    aes128_shuffle_encrypt_block(
        &ctx,
        plaintext,
        output
    );

    print_hex(
        "Key:",
        key,
        sizeof(key)
    );

    print_hex(
        "Plaintext:",
        plaintext,
        sizeof(plaintext)
    );

    print_hex(
        "Expected ciphertext:",
        expected,
        sizeof(expected)
    );

    print_hex(
        "Shuffle ciphertext:",
        output,
        sizeof(output)
    );

    if (memcmp(
            output,
            expected,
            sizeof(expected)
        ) != 0) {
        printf(
            "[FAIL] Shuffle standard vector\n"
        );

        return 1;
    }

    printf(
        "[PASS] Shuffle standard vector\n"
    );

    return 0;
}

static int differential_test(void)
{
    enum {
        TEST_COUNT = 10000
    };

    for (unsigned test_index = 0;
         test_index < TEST_COUNT;
         ++test_index) {
        uint8_t key[16];
        uint8_t plaintext[16];

        uint8_t ref_output[16];
        uint8_t ttable_output[16];
        uint8_t shuffle_output[16];
        uint8_t recovered[16];

        aes128_ref_ctx ref_ctx;
        aes128_ttable_ctx ttable_ctx;
        aes128_shuffle_ctx shuffle_ctx;

        fill_random(key, sizeof(key));
        fill_random(
            plaintext,
            sizeof(plaintext)
        );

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
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] setkey failed at test %u\n",
                test_index
            );

            return 1;
        }

        aes128_ref_encrypt_block(
            &ref_ctx,
            plaintext,
            ref_output
        );

        aes128_ttable_encrypt_block(
            &ttable_ctx,
            plaintext,
            ttable_output
        );

        aes128_shuffle_encrypt_block(
            &shuffle_ctx,
            plaintext,
            shuffle_output
        );

        if (memcmp(
                ref_output,
                shuffle_output,
                sizeof(ref_output)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] REF/Shuffle mismatch "
                "at test %u\n",
                test_index
            );

            print_hex(
                "Key:",
                key,
                sizeof(key)
            );

            print_hex(
                "Plaintext:",
                plaintext,
                sizeof(plaintext)
            );

            print_hex(
                "Reference:",
                ref_output,
                sizeof(ref_output)
            );

            print_hex(
                "Shuffle:",
                shuffle_output,
                sizeof(shuffle_output)
            );

            return 1;
        }

        if (memcmp(
                ttable_output,
                shuffle_output,
                sizeof(ttable_output)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] T-table/Shuffle mismatch "
                "at test %u\n",
                test_index
            );

            return 1;
        }

        /*
         * 用基础解密程序验证 Shuffle 密文。
         */
        aes128_ref_decrypt_block(
            &ref_ctx,
            shuffle_output,
            recovered
        );

        if (memcmp(
                recovered,
                plaintext,
                sizeof(plaintext)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] Shuffle ciphertext "
                "decryption mismatch at test %u\n",
                test_index
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d Shuffle differential "
        "tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int inplace_test(void)
{
    static const uint8_t key[16] = {
        0x00,0x01,0x02,0x03,
        0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,
        0x0c,0x0d,0x0e,0x0f
    };

    static const uint8_t plaintext[16] = {
        0x00,0x11,0x22,0x33,
        0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,
        0xcc,0xdd,0xee,0xff
    };

    static const uint8_t expected[16] = {
        0x69,0xc4,0xe0,0xd8,
        0x6a,0x7b,0x04,0x30,
        0xd8,0xcd,0xb7,0x80,
        0x70,0xb4,0xc5,0x5a
    };

    aes128_shuffle_ctx ctx;
    uint8_t buffer[16];

    memcpy(
        buffer,
        plaintext,
        sizeof(buffer)
    );

    if (aes128_shuffle_setkey(
            &ctx,
            key
        ) != 0) {
        return 1;
    }

    aes128_shuffle_encrypt_block(
        &ctx,
        buffer,
        buffer
    );

    if (memcmp(
            buffer,
            expected,
            sizeof(expected)
        ) != 0) {
        printf(
            "[FAIL] Shuffle in-place encryption\n"
        );

        return 1;
    }

    printf(
        "[PASS] Shuffle in-place encryption\n"
    );

    return 0;
}

int main(void)
{
    int failures = 0;

    printf(
        "========================================\n"
    );

    printf(
        " AES-128 Shuffle/PSHUFB test\n"
    );

    printf(
        "========================================\n"
    );

    failures += standard_vector_test();
    failures += differential_test();
    failures += inplace_test();

    printf(
        "----------------------------------------\n"
    );

    if (failures == 0) {
        printf(
            "[PASS] All AES Shuffle tests passed.\n"
        );

        return 0;
    }

    printf(
        "[FAIL] %d Shuffle test group(s) failed.\n",
        failures
    );

    return 1;
}
