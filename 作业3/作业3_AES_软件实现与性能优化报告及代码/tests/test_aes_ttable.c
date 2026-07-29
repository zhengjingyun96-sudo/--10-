#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t rng_state =
    UINT64_C(0x8f3c17d29ab405e1);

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

    aes128_ttable_ctx ctx;
    uint8_t output[16];

    if (aes128_ttable_setkey(&ctx, key) != 0) {
        fprintf(stderr, "[FAIL] T-table setkey failed.\n");
        return 1;
    }

    aes128_ttable_encrypt_block(
        &ctx,
        plaintext,
        output
    );

    print_hex("Key:", key, sizeof(key));
    print_hex("Plaintext:", plaintext, sizeof(plaintext));
    print_hex("Expected ciphertext:", expected, sizeof(expected));
    print_hex("T-table ciphertext:", output, sizeof(output));

    if (memcmp(output, expected, sizeof(expected)) != 0) {
        printf("[FAIL] T-table standard vector\n");
        return 1;
    }

    printf("[PASS] T-table standard vector\n");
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
        uint8_t recovered[16];

        aes128_ref_ctx ref_ctx;
        aes128_ttable_ctx ttable_ctx;

        fill_random(key, sizeof(key));
        fill_random(plaintext, sizeof(plaintext));

        if (aes128_ref_setkey(&ref_ctx, key) != 0 ||
            aes128_ttable_setkey(&ttable_ctx, key) != 0) {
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

        if (memcmp(
                ref_output,
                ttable_output,
                sizeof(ref_output)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] Differential mismatch at test %u\n",
                test_index
            );

            print_hex("Key:", key, sizeof(key));
            print_hex("Plaintext:", plaintext, sizeof(plaintext));
            print_hex("Reference:", ref_output, sizeof(ref_output));
            print_hex("T-table:", ttable_output, sizeof(ttable_output));

            return 1;
        }

        /*
         * 使用基础解密实现恢复 T-table 产生的密文。
         */
        aes128_ref_decrypt_block(
            &ref_ctx,
            ttable_output,
            recovered
        );

        if (memcmp(
                recovered,
                plaintext,
                sizeof(plaintext)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] T-table ciphertext could not be "
                "decrypted at test %u\n",
                test_index
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d T-table differential tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

int main(void)
{
    int failures = 0;

    printf("========================================\n");
    printf(" AES-128 T-table implementation test\n");
    printf("========================================\n");

    failures += standard_vector_test();
    failures += differential_test();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All AES T-table tests passed.\n");
        return 0;
    }

    printf("[FAIL] %d T-table test group(s) failed.\n",
           failures);

    return 1;
}
