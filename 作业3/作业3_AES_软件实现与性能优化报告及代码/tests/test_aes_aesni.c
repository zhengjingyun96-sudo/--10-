#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t rng_state =
    UINT64_C(0x3141592653589793);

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
    printf("%-25s", label);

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

    aes128_ref_ctx ref_ctx;
    aes128_aesni_ctx aesni_ctx;

    uint8_t ciphertext[16];
    uint8_t recovered[16];

    if (aes128_ref_setkey(
            &ref_ctx,
            key
        ) != 0 ||
        aes128_aesni_setkey(
            &aesni_ctx,
            key
        ) != 0) {
        printf("[FAIL] AES-NI key setup\n");
        return 1;
    }

    /*
     * 验证 AESKEYGENASSIST 产生的加密轮密钥
     * 与基础软件密钥扩展完全一致。
     */
    if (memcmp(
            ref_ctx.round_keys,
            aesni_ctx.encryption_round_keys,
            AES128_EXPANDED_KEY_SIZE
        ) != 0) {
        printf(
            "[FAIL] AES-NI key schedule mismatch\n"
        );

        return 1;
    }

    aes128_aesni_encrypt_block(
        &aesni_ctx,
        plaintext,
        ciphertext
    );

    aes128_aesni_decrypt_block(
        &aesni_ctx,
        ciphertext,
        recovered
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
        "AES-NI ciphertext:",
        ciphertext,
        sizeof(ciphertext)
    );

    print_hex(
        "Recovered plaintext:",
        recovered,
        sizeof(recovered)
    );

    if (memcmp(
            ciphertext,
            expected,
            sizeof(expected)
        ) != 0) {
        printf(
            "[FAIL] AES-NI standard encryption vector\n"
        );

        return 1;
    }

    if (memcmp(
            recovered,
            plaintext,
            sizeof(plaintext)
        ) != 0) {
        printf(
            "[FAIL] AES-NI standard decryption vector\n"
        );

        return 1;
    }

    printf(
        "[PASS] AES-NI key schedule\n"
    );

    printf(
        "[PASS] AES-NI standard encryption vector\n"
    );

    printf(
        "[PASS] AES-NI standard decryption vector\n"
    );

    return 0;
}

static int random_differential_test(void)
{
    enum {
        TEST_COUNT = 10000
    };

    for (unsigned test_index = 0;
         test_index < TEST_COUNT;
         ++test_index) {
        uint8_t key[16];
        uint8_t plaintext[16];
        uint8_t reference[16];
        uint8_t aesni_output[16];
        uint8_t recovered[16];

        aes128_ref_ctx ref_ctx;
        aes128_aesni_ctx aesni_ctx;

        fill_random(key, sizeof(key));
        fill_random(
            plaintext,
            sizeof(plaintext)
        );

        if (aes128_ref_setkey(
                &ref_ctx,
                key
            ) != 0 ||
            aes128_aesni_setkey(
                &aesni_ctx,
                key
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] setkey at test %u\n",
                test_index
            );

            return 1;
        }

        if (memcmp(
                ref_ctx.round_keys,
                aesni_ctx.encryption_round_keys,
                AES128_EXPANDED_KEY_SIZE
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] key schedule mismatch "
                "at test %u\n",
                test_index
            );

            return 1;
        }

        aes128_ref_encrypt_block(
            &ref_ctx,
            plaintext,
            reference
        );

        aes128_aesni_encrypt_block(
            &aesni_ctx,
            plaintext,
            aesni_output
        );

        if (memcmp(
                reference,
                aesni_output,
                sizeof(reference)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] encryption mismatch "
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
                reference,
                sizeof(reference)
            );

            print_hex(
                "AES-NI:",
                aesni_output,
                sizeof(aesni_output)
            );

            return 1;
        }

        aes128_aesni_decrypt_block(
            &aesni_ctx,
            aesni_output,
            recovered
        );

        if (memcmp(
                recovered,
                plaintext,
                sizeof(plaintext)
            ) != 0) {
            fprintf(
                stderr,
                "[FAIL] decryption mismatch "
                "at test %u\n",
                test_index
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d AES-NI differential "
        "tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int parallel_test(void)
{
    uint8_t key[16];
    uint8_t input[128];

    uint8_t reference[128];
    uint8_t output4[64];
    uint8_t output8[128];
    uint8_t inplace[128];

    aes128_ref_ctx ref_ctx;
    aes128_aesni_ctx aesni_ctx;

    fill_random(key, sizeof(key));
    fill_random(input, sizeof(input));

    if (aes128_ref_setkey(
            &ref_ctx,
            key
        ) != 0 ||
        aes128_aesni_setkey(
            &aesni_ctx,
            key
        ) != 0) {
        return 1;
    }

    for (size_t offset = 0;
         offset < sizeof(reference);
         offset += AES128_BLOCK_SIZE) {
        aes128_ref_encrypt_block(
            &ref_ctx,
            &input[offset],
            &reference[offset]
        );
    }

    aes128_aesni_encrypt4(
        &aesni_ctx,
        input,
        output4
    );

    if (memcmp(
            output4,
            reference,
            sizeof(output4)
        ) != 0) {
        printf(
            "[FAIL] AES-NI 4-way encryption\n"
        );

        return 1;
    }

    aes128_aesni_encrypt8(
        &aesni_ctx,
        input,
        output8
    );

    if (memcmp(
            output8,
            reference,
            sizeof(output8)
        ) != 0) {
        printf(
            "[FAIL] AES-NI 8-way encryption\n"
        );

        return 1;
    }

    memcpy(
        inplace,
        input,
        sizeof(inplace)
    );

    aes128_aesni_encrypt8(
        &aesni_ctx,
        inplace,
        inplace
    );

    if (memcmp(
            inplace,
            reference,
            sizeof(reference)
        ) != 0) {
        printf(
            "[FAIL] AES-NI 8-way in-place encryption\n"
        );

        return 1;
    }

    printf(
        "[PASS] AES-NI 4-way encryption\n"
    );

    printf(
        "[PASS] AES-NI 8-way encryption\n"
    );

    printf(
        "[PASS] AES-NI 8-way in-place encryption\n"
    );

    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes")) {
        fprintf(
            stderr,
            "[SKIP] CPU does not expose AES-NI.\n"
        );

        return 77;
    }
#else
    fprintf(
        stderr,
        "[SKIP] AES-NI test requires x86.\n"
    );

    return 77;
#endif

    int failures = 0;

    printf(
        "========================================\n"
    );

    printf(
        " AES-128 AES-NI implementation test\n"
    );

    printf(
        "========================================\n"
    );

    failures += standard_vector_test();
    failures += random_differential_test();
    failures += parallel_test();

    printf(
        "----------------------------------------\n"
    );

    if (failures == 0) {
        printf(
            "[PASS] All AES-NI tests passed.\n"
        );

        return 0;
    }

    printf(
        "[FAIL] %d AES-NI test group(s) failed.\n",
        failures
    );

    return 1;
}
