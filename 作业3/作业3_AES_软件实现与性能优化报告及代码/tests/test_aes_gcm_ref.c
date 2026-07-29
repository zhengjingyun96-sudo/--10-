#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_RANDOM_LENGTH 1024U

static uint64_t rng_state =
    UINT64_C(0xbb67ae8584caa73b);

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
    printf("%-24s", label);

    for (size_t i = 0; i < length; ++i) {
        printf("%02x", data[i]);
    }

    putchar('\n');
}

static int empty_plaintext_vector(void)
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

    if (aes128_aesni_setkey(&ctx, key) != 0) {
        return 1;
    }

    if (aes128_gcm_ref_encrypt(
            &ctx,
            iv,
            NULL,
            0,
            NULL,
            NULL,
            0,
            tag
        ) != 0) {
        printf("[FAIL] GCM empty encryption call\n");
        return 1;
    }

    print_hex("Empty expected tag:", expected_tag, 16);
    print_hex("Empty actual tag:", tag, 16);

    if (memcmp(tag, expected_tag, 16) != 0) {
        printf("[FAIL] GCM empty plaintext vector\n");
        return 1;
    }

    printf("[PASS] GCM empty plaintext vector\n");
    return 0;
}

static int single_block_vector(void)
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

    if (aes128_gcm_ref_encrypt(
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

    print_hex("Expected ciphertext:", expected_ciphertext, 16);
    print_hex("Actual ciphertext:", ciphertext, 16);
    print_hex("Expected tag:", expected_tag, 16);
    print_hex("Actual tag:", tag, 16);

    if (memcmp(
            ciphertext,
            expected_ciphertext,
            16
        ) != 0 ||
        memcmp(
            tag,
            expected_tag,
            16
        ) != 0) {
        printf("[FAIL] GCM single-block vector\n");
        return 1;
    }

    if (aes128_gcm_ref_decrypt(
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
        printf("[FAIL] GCM single-block decryption\n");
        return 1;
    }

    printf("[PASS] GCM single-block vector\n");
    printf("[PASS] GCM single-block decryption\n");

    return 0;
}

static int aad_partial_vector(void)
{
    static const uint8_t key[16] = {
        0xfe,0xff,0xe9,0x92,
        0x86,0x65,0x73,0x1c,
        0x6d,0x6a,0x8f,0x94,
        0x67,0x30,0x83,0x08
    };

    static const uint8_t iv[12] = {
        0xca,0xfe,0xba,0xbe,
        0xfa,0xce,0xdb,0xad,
        0xde,0xca,0xf8,0x88
    };

    static const uint8_t aad[20] = {
        0xfe,0xed,0xfa,0xce,
        0xde,0xad,0xbe,0xef,
        0xfe,0xed,0xfa,0xce,
        0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };

    static const uint8_t plaintext[60] = {
        0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,
        0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,

        0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,
        0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,

        0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,
        0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,

        0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,
        0xba,0x63,0x7b,0x39
    };

    static const uint8_t expected_ciphertext[60] = {
        0x42,0x83,0x1e,0xc2,0x21,0x77,0x74,0x24,
        0x4b,0x72,0x21,0xb7,0x84,0xd0,0xd4,0x9c,

        0xe3,0xaa,0x21,0x2f,0x2c,0x02,0xa4,0xe0,
        0x35,0xc1,0x7e,0x23,0x29,0xac,0xa1,0x2e,

        0x21,0xd5,0x14,0xb2,0x54,0x66,0x93,0x1c,
        0x7d,0x8f,0x6a,0x5a,0xac,0x84,0xaa,0x05,

        0x1b,0xa3,0x0b,0x39,0x6a,0x0a,0xac,0x97,
        0x3d,0x58,0xe0,0x91
    };

    static const uint8_t expected_tag[16] = {
        0x5b,0xc9,0x4f,0xbc,
        0x32,0x21,0xa5,0xdb,
        0x94,0xfa,0xe9,0x5a,
        0xe7,0x12,0x1a,0x47
    };

    aes128_aesni_ctx ctx;
    uint8_t ciphertext[60];
    uint8_t recovered[60];
    uint8_t tag[16];

    aes128_aesni_setkey(&ctx, key);

    if (aes128_gcm_ref_encrypt(
            &ctx,
            iv,
            aad,
            sizeof(aad),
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
            "Expected tag:",
            expected_tag,
            sizeof(expected_tag)
        );

        print_hex(
            "Actual tag:",
            tag,
            sizeof(tag)
        );

        printf("[FAIL] GCM AAD/partial vector\n");
        return 1;
    }

    if (aes128_gcm_ref_decrypt(
            &ctx,
            iv,
            aad,
            sizeof(aad),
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
        printf("[FAIL] GCM AAD/partial decryption\n");
        return 1;
    }

    printf("[PASS] GCM AAD/partial vector\n");
    printf("[PASS] GCM AAD/partial decryption\n");

    return 0;
}

static int random_round_trip_test(void)
{
    static const size_t lengths[] = {
        0,1,2,15,16,17,31,32,33,
        63,64,65,127,128,129,
        255,256,257,511,512,1024
    };

    static const size_t aad_lengths[] = {
        0,1,7,15,16,17,31,32,33,64
    };

    enum {
        TEST_COUNT = 500
    };

    uint8_t plaintext[MAX_RANDOM_LENGTH];
    uint8_t ciphertext[MAX_RANDOM_LENGTH];
    uint8_t recovered[MAX_RANDOM_LENGTH];
    uint8_t aad[64];

    for (unsigned test = 0;
         test < TEST_COUNT;
         ++test) {
        uint8_t key[16];
        uint8_t iv[12];
        uint8_t tag[16];

        const size_t length =
            lengths[
                test %
                (sizeof(lengths) / sizeof(lengths[0]))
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
        fill_random(plaintext, length);

        if (aes128_aesni_setkey(&ctx, key) != 0) {
            return 1;
        }

        if (aes128_gcm_ref_encrypt(
                &ctx,
                iv,
                aad_length > 0U ? aad : NULL,
                aad_length,
                length > 0U ? plaintext : NULL,
                length > 0U ? ciphertext : NULL,
                length,
                tag
            ) != 0) {
            printf(
                "[FAIL] GCM random encryption at %u\n",
                test
            );

            return 1;
        }

        if (aes128_gcm_ref_decrypt(
                &ctx,
                iv,
                aad_length > 0U ? aad : NULL,
                aad_length,
                length > 0U ? ciphertext : NULL,
                length > 0U ? recovered : NULL,
                length,
                tag
            ) != 0 ||
            memcmp(
                plaintext,
                recovered,
                length
            ) != 0) {
            printf(
                "[FAIL] GCM random round trip at %u\n",
                test
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d GCM random round-trip tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int tag_tamper_test(void)
{
    uint8_t key[16] = {0};
    uint8_t iv[12] = {0};
    uint8_t plaintext[32] = {0};
    uint8_t ciphertext[32];
    uint8_t recovered[32];
    uint8_t tag[16];

    aes128_aesni_ctx ctx;

    aes128_aesni_setkey(&ctx, key);

    aes128_gcm_ref_encrypt(
        &ctx,
        iv,
        NULL,
        0,
        plaintext,
        ciphertext,
        sizeof(plaintext),
        tag
    );

    tag[7] ^= 0x01U;

    memset(recovered, 0xa5, sizeof(recovered));

    const int result =
        aes128_gcm_ref_decrypt(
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
        printf("[FAIL] GCM modified-tag rejection\n");
        return 1;
    }

    for (size_t i = 0;
         i < sizeof(recovered);
         ++i) {
        if (recovered[i] != 0U) {
            printf("[FAIL] GCM plaintext not cleared\n");
            return 1;
        }
    }

    printf("[PASS] GCM modified-tag rejection\n");
    printf("[PASS] GCM plaintext cleared on failure\n");

    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes")) {
        printf("[SKIP] AES-NI is unavailable.\n");
        return 77;
    }
#endif

    int failures = 0;

    printf("========================================\n");
    printf(" AES-128-GCM reference GHASH test\n");
    printf("========================================\n");

    failures += empty_plaintext_vector();
    failures += single_block_vector();
    failures += aad_partial_vector();
    failures += random_round_trip_test();
    failures += tag_tamper_test();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All reference GCM tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d GCM test group(s) failed.\n",
        failures
    );

    return 1;
}
