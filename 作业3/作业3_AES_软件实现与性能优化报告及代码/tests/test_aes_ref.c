#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

static int check_equal(
    const char *test_name,
    const uint8_t *actual,
    const uint8_t *expected,
    size_t length
)
{
    if (memcmp(actual, expected, length) != 0) {
        printf("[FAIL] %s\n", test_name);

        print_hex(
            "Actual:",
            actual,
            length
        );

        print_hex(
            "Expected:",
            expected,
            length
        );

        return 1;
    }

    printf("[PASS] %s\n", test_name);
    return 0;
}

static int test_aes128_standard_vector(void)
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

    static const uint8_t expected_ciphertext[16] = {
        0x69,0xc4,0xe0,0xd8,
        0x6a,0x7b,0x04,0x30,
        0xd8,0xcd,0xb7,0x80,
        0x70,0xb4,0xc5,0x5a
    };

    /*
     * 原始密钥：
     * 000102030405060708090a0b0c0d0e0f
     *
     * 第 1 轮密钥：
     * d6aa74fdd2af72fadaa678f1d6ab76fe
     */
    static const uint8_t expected_round1_key[16] = {
        0xd6,0xaa,0x74,0xfd,
        0xd2,0xaf,0x72,0xfa,
        0xda,0xa6,0x78,0xf1,
        0xd6,0xab,0x76,0xfe
    };

    /*
     * 第 10 轮加密密钥：
     * 13111d7fe3944a17f307a78b4d2b30c5
     */
    static const uint8_t expected_round10_key[16] = {
        0x13,0x11,0x1d,0x7f,
        0xe3,0x94,0x4a,0x17,
        0xf3,0x07,0xa7,0x8b,
        0x4d,0x2b,0x30,0xc5
    };

    aes128_ref_ctx ctx;
    uint8_t ciphertext[16];
    uint8_t recovered[16];
    uint8_t inplace[16];

    int failures = 0;

    if (aes128_ref_setkey(&ctx, key) != 0) {
        fprintf(
            stderr,
            "[FAIL] aes128_ref_setkey returned an error.\n"
        );

        return 1;
    }

    printf("========================================\n");
    printf(" AES-128 reference implementation test\n");
    printf("========================================\n");

    print_hex("Key:", key, sizeof(key));
    print_hex(
        "Plaintext:",
        plaintext,
        sizeof(plaintext)
    );

    print_hex(
        "Round key 1:",
        &ctx.round_keys[16],
        16
    );

    print_hex(
        "Round key 10:",
        &ctx.round_keys[160],
        16
    );

    failures += check_equal(
        "AES-128 round key 1",
        &ctx.round_keys[16],
        expected_round1_key,
        16
    );

    failures += check_equal(
        "AES-128 round key 10",
        &ctx.round_keys[160],
        expected_round10_key,
        16
    );

    aes128_ref_encrypt_block(
        &ctx,
        plaintext,
        ciphertext
    );

    print_hex(
        "Expected ciphertext:",
        expected_ciphertext,
        sizeof(expected_ciphertext)
    );

    print_hex(
        "Actual ciphertext:",
        ciphertext,
        sizeof(ciphertext)
    );

    failures += check_equal(
        "AES-128 encryption vector",
        ciphertext,
        expected_ciphertext,
        16
    );

    aes128_ref_decrypt_block(
        &ctx,
        ciphertext,
        recovered
    );

    print_hex(
        "Recovered plaintext:",
        recovered,
        sizeof(recovered)
    );

    failures += check_equal(
        "AES-128 decryption round trip",
        recovered,
        plaintext,
        16
    );

    /*
     * 检查原地加密：
     * input 和 output 指向同一个缓冲区。
     */
    memcpy(inplace, plaintext, 16);

    aes128_ref_encrypt_block(
        &ctx,
        inplace,
        inplace
    );

    failures += check_equal(
        "AES-128 in-place encryption",
        inplace,
        expected_ciphertext,
        16
    );

    aes128_ref_decrypt_block(
        &ctx,
        inplace,
        inplace
    );

    failures += check_equal(
        "AES-128 in-place decryption",
        inplace,
        plaintext,
        16
    );

    if (failures == 0) {
        printf("----------------------------------------\n");
        printf("[PASS] All AES-128 reference tests passed.\n");
        return 0;
    }

    printf("----------------------------------------\n");
    printf("[FAIL] %d AES-128 test(s) failed.\n", failures);
    return 1;
}

int main(void)
{
    return test_aes128_standard_vector();
}
