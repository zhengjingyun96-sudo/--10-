#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_MESSAGE_LENGTH 2048U
#define MAX_AAD_LENGTH 96U

static uint64_t rng_state =
    UINT64_C(0x3c6ef372fe94f82b);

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

static int empty_vector_test(void)
{
    static const uint8_t key[16] = {0};
    static const uint8_t iv[12] = {0};

    static const uint8_t expected_tag[16] = {
        0x58,0xe2,0xfc,0xce,
        0xfa,0x7e,0x30,0x61,
        0x36,0x7f,0x1d,0x57,
        0xa4,0xe7,0x45,0x5a
    };

    aes128_aesni_ctx ctx;
    uint8_t tag[16];

    aes128_aesni_setkey(&ctx, key);

    if (aes128_gcm_pclmul_encrypt(
            &ctx,
            iv,
            NULL,
            0,
            NULL,
            NULL,
            0,
            tag
        ) != 0 ||
        memcmp(tag, expected_tag, 16) != 0) {
        print_hex("Expected tag:", expected_tag, 16);
        print_hex("Actual tag:", tag, 16);

        printf("[FAIL] PCLMUL GCM empty vector\n");
        return 1;
    }

    printf("[PASS] PCLMUL GCM empty vector\n");
    return 0;
}

static int single_block_vector_test(void)
{
    static const uint8_t key[16] = {0};
    static const uint8_t iv[12] = {0};
    static const uint8_t plaintext[16] = {0};

    static const uint8_t expected_ciphertext[16] = {
        0x03,0x88,0xda,0xce,
        0x60,0xb6,0xa3,0x92,
        0xf3,0x28,0xc2,0xb9,
        0x71,0xb2,0xfe,0x78
    };

    static const uint8_t expected_tag[16] = {
        0xab,0x6e,0x47,0xd4,
        0x2c,0xec,0x13,0xbd,
        0xf5,0x3a,0x67,0xb2,
        0x12,0x57,0xbd,0xdf
    };

    aes128_aesni_ctx ctx;

    uint8_t ciphertext[16];
    uint8_t recovered[16];
    uint8_t tag[16];

    aes128_aesni_setkey(&ctx, key);

    if (aes128_gcm_pclmul_encrypt(
            &ctx,
            iv,
            NULL,
            0,
            plaintext,
            ciphertext,
            sizeof(plaintext),
            tag
        ) != 0) {
        return 1;
    }

    if (memcmp(
            ciphertext,
            expected_ciphertext,
            sizeof(ciphertext)
        ) != 0 ||
        memcmp(
            tag,
            expected_tag,
            sizeof(tag)
        ) != 0) {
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

        print_hex(
            "Expected tag:",
            expected_tag,
            sizeof(expected_tag)
        );

        print_hex(
            "Actual tag:",
            tag,
            sizeof(tag)
        );

        printf("[FAIL] PCLMUL GCM single-block vector\n");
        return 1;
    }

    if (aes128_gcm_pclmul_decrypt(
            &ctx,
            iv,
            NULL,
            0,
            ciphertext,
            recovered,
            sizeof(ciphertext),
            tag
        ) != 0 ||
        memcmp(
            recovered,
            plaintext,
            sizeof(plaintext)
        ) != 0) {
        printf("[FAIL] PCLMUL GCM single-block decrypt\n");
        return 1;
    }

    printf("[PASS] PCLMUL GCM single-block vector\n");
    printf("[PASS] PCLMUL GCM single-block decrypt\n");

    return 0;
}

static int random_differential_test(void)
{
    static const size_t message_lengths[] = {
        0,1,2,15,16,17,
        31,32,33,
        63,64,65,
        127,128,129,
        255,256,257,
        511,512,513,
        1023,1024,2048
    };

    static const size_t aad_lengths[] = {
        0,1,7,15,16,17,
        31,32,33,63,64,65,95,96
    };

    enum {
        TEST_COUNT = 1000
    };

    uint8_t aad[MAX_AAD_LENGTH];
    uint8_t plaintext[MAX_MESSAGE_LENGTH];

    uint8_t ref_ciphertext[MAX_MESSAGE_LENGTH];
    uint8_t pclmul_ciphertext[MAX_MESSAGE_LENGTH];
    uint8_t recovered[MAX_MESSAGE_LENGTH];

    for (unsigned test = 0;
         test < TEST_COUNT;
         ++test) {
        uint8_t key[16];
        uint8_t iv[12];

        uint8_t ref_tag[16];
        uint8_t pclmul_tag[16];

        const size_t message_length =
            message_lengths[
                test %
                (sizeof(message_lengths) /
                 sizeof(message_lengths[0]))
            ];

        const size_t aad_length =
            aad_lengths[
                test %
                (sizeof(aad_lengths) /
                 sizeof(aad_lengths[0]))
            ];

        aes128_aesni_ctx ctx;

        fill_random(key, sizeof(key));
        fill_random(iv, sizeof(iv));
        fill_random(aad, aad_length);
        fill_random(plaintext, message_length);

        if (aes128_aesni_setkey(&ctx, key) != 0) {
            return 1;
        }

        if (aes128_gcm_ref_encrypt(
                &ctx,
                iv,
                aad,
                aad_length,
                plaintext,
                ref_ciphertext,
                message_length,
                ref_tag
            ) != 0) {
            printf(
                "[FAIL] Reference GCM failed at %u\n",
                test
            );

            return 1;
        }

        if (aes128_gcm_pclmul_encrypt(
                &ctx,
                iv,
                aad,
                aad_length,
                plaintext,
                pclmul_ciphertext,
                message_length,
                pclmul_tag
            ) != 0) {
            printf(
                "[FAIL] PCLMUL GCM failed at %u\n",
                test
            );

            return 1;
        }

        if (memcmp(
                ref_ciphertext,
                pclmul_ciphertext,
                message_length
            ) != 0 ||
            memcmp(
                ref_tag,
                pclmul_tag,
                sizeof(ref_tag)
            ) != 0) {
            printf(
                "[FAIL] GCM differential mismatch "
                "at test %u, length %zu, AAD %zu\n",
                test,
                message_length,
                aad_length
            );

            print_hex("Reference tag:", ref_tag, 16);
            print_hex("PCLMUL tag:", pclmul_tag, 16);

            return 1;
        }

        if (aes128_gcm_pclmul_decrypt(
                &ctx,
                iv,
                aad,
                aad_length,
                pclmul_ciphertext,
                recovered,
                message_length,
                pclmul_tag
            ) != 0 ||
            memcmp(
                recovered,
                plaintext,
                message_length
            ) != 0) {
            printf(
                "[FAIL] PCLMUL GCM decrypt mismatch "
                "at test %u\n",
                test
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d PCLMUL GCM differential tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int modified_tag_test(void)
{
    uint8_t key[16] = {0};
    uint8_t iv[12] = {0};
    uint8_t plaintext[48] = {0};

    uint8_t ciphertext[48];
    uint8_t recovered[48];
    uint8_t tag[16];

    aes128_aesni_ctx ctx;

    aes128_aesni_setkey(&ctx, key);

    aes128_gcm_pclmul_encrypt(
        &ctx,
        iv,
        NULL,
        0,
        plaintext,
        ciphertext,
        sizeof(plaintext),
        tag
    );

    tag[5] ^= 0x80U;

    memset(recovered, 0xa5, sizeof(recovered));

    const int result =
        aes128_gcm_pclmul_decrypt(
            &ctx,
            iv,
            NULL,
            0,
            ciphertext,
            recovered,
            sizeof(ciphertext),
            tag
        );

    if (result != -2) {
        printf("[FAIL] PCLMUL GCM accepted modified tag\n");
        return 1;
    }

    for (size_t i = 0; i < sizeof(recovered); ++i) {
        if (recovered[i] != 0U) {
            printf(
                "[FAIL] PCLMUL GCM did not clear plaintext\n"
            );

            return 1;
        }
    }

    printf("[PASS] PCLMUL GCM rejects modified tag\n");
    printf("[PASS] PCLMUL GCM clears failed plaintext\n");

    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes") ||
        !__builtin_cpu_supports("pclmul")) {
        printf(
            "[SKIP] AES-NI or PCLMULQDQ unavailable.\n"
        );

        return 77;
    }
#endif

    int failures = 0;

    printf("========================================\n");
    printf(" AES-128-GCM PCLMULQDQ test\n");
    printf("========================================\n");

    failures += empty_vector_test();
    failures += single_block_vector_test();
    failures += random_differential_test();
    failures += modified_tag_test();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All PCLMUL GCM tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d PCLMUL GCM test group(s) failed.\n",
        failures
    );

    return 1;
}
