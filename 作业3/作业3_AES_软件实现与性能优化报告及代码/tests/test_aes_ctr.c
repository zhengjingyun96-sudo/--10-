#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_TEST_LENGTH 4096U

static uint64_t rng_state =
    UINT64_C(0x6a09e667f3bcc909);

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
        0x2b,0x7e,0x15,0x16,
        0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,
        0x09,0xcf,0x4f,0x3c
    };

    static const uint8_t counter[16] = {
        0xf0,0xf1,0xf2,0xf3,
        0xf4,0xf5,0xf6,0xf7,
        0xf8,0xf9,0xfa,0xfb,
        0xfc,0xfd,0xfe,0xff
    };

    static const uint8_t plaintext[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,

        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,

        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,
        0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,

        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,
        0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
    };

    static const uint8_t expected[64] = {
        0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,
        0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce,

        0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,
        0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff,

        0x5a,0xe4,0xdf,0x3e,0xdb,0xd5,0xd3,0x5e,
        0x5b,0x4f,0x09,0x02,0x0d,0xb0,0x3e,0xab,

        0x1e,0x03,0x1d,0xda,0x2f,0xbe,0x03,0xd1,
        0x79,0x21,0x70,0xa0,0xf3,0x00,0x9c,0xee
    };

    aes128_ref_ctx ref_ctx;
    aes128_ttable_ctx ttable_ctx;
    aes128_aesni_ctx aesni_ctx;

    uint8_t ref_output[64];
    uint8_t ttable_output[64];
    uint8_t aesni1_output[64];
    uint8_t aesni4_output[64];
    uint8_t aesni8_output[64];
    uint8_t recovered[64];

    if (aes128_ref_setkey(&ref_ctx, key) != 0 ||
        aes128_ttable_setkey(&ttable_ctx, key) != 0 ||
        aes128_aesni_setkey(&aesni_ctx, key) != 0) {
        printf("[FAIL] CTR standard-vector key setup\n");
        return 1;
    }

    aes128_ctr_ref_crypt(
        &ref_ctx,
        counter,
        plaintext,
        ref_output,
        sizeof(plaintext)
    );

    aes128_ctr_ttable_crypt(
        &ttable_ctx,
        counter,
        plaintext,
        ttable_output,
        sizeof(plaintext)
    );

    aes128_ctr_aesni_1way_crypt(
        &aesni_ctx,
        counter,
        plaintext,
        aesni1_output,
        sizeof(plaintext)
    );

    aes128_ctr_aesni_4way_crypt(
        &aesni_ctx,
        counter,
        plaintext,
        aesni4_output,
        sizeof(plaintext)
    );

    aes128_ctr_aesni_8way_crypt(
        &aesni_ctx,
        counter,
        plaintext,
        aesni8_output,
        sizeof(plaintext)
    );

    print_hex("Key:", key, sizeof(key));
    print_hex("Initial counter:", counter, sizeof(counter));
    print_hex("Expected block 1:", expected, 16);
    print_hex("Actual block 1:", aesni8_output, 16);

    if (memcmp(ref_output, expected, 64) != 0 ||
        memcmp(ttable_output, expected, 64) != 0 ||
        memcmp(aesni1_output, expected, 64) != 0 ||
        memcmp(aesni4_output, expected, 64) != 0 ||
        memcmp(aesni8_output, expected, 64) != 0) {
        printf("[FAIL] AES-CTR standard vector\n");
        return 1;
    }

    /*
     * CTR 解密与加密是同一运算。
     */
    aes128_ctr_aesni_8way_crypt(
        &aesni_ctx,
        counter,
        aesni8_output,
        recovered,
        sizeof(recovered)
    );

    if (memcmp(
            recovered,
            plaintext,
            sizeof(plaintext)
        ) != 0) {
        printf("[FAIL] AES-CTR standard decryption\n");
        return 1;
    }

    printf("[PASS] AES-CTR standard vector\n");
    printf("[PASS] AES-CTR standard decryption\n");

    return 0;
}

static int random_differential_test(void)
{
    static const size_t lengths[] = {
        0, 1, 2, 15, 16, 17,
        31, 32, 33,
        63, 64, 65,
        127, 128, 129,
        255, 256, 257,
        1023, 1024, 4096
    };

    enum {
        TEST_COUNT = 1000
    };

    uint8_t input[MAX_TEST_LENGTH];
    uint8_t reference[MAX_TEST_LENGTH];
    uint8_t candidate[MAX_TEST_LENGTH];
    uint8_t recovered[MAX_TEST_LENGTH];

    for (unsigned test = 0;
         test < TEST_COUNT;
         ++test) {
        uint8_t key[16];
        uint8_t counter[16];

        const size_t length =
            lengths[
                test %
                (sizeof(lengths) / sizeof(lengths[0]))
            ];

        aes128_ref_ctx ref_ctx;
        aes128_ttable_ctx ttable_ctx;
        aes128_aesni_ctx aesni_ctx;

        fill_random(key, sizeof(key));
        fill_random(counter, sizeof(counter));
        fill_random(input, length);

        if (aes128_ref_setkey(&ref_ctx, key) != 0 ||
            aes128_ttable_setkey(&ttable_ctx, key) != 0 ||
            aes128_aesni_setkey(&aesni_ctx, key) != 0) {
            printf("[FAIL] CTR setkey at test %u\n", test);
            return 1;
        }

        if (aes128_ctr_ref_crypt(
                &ref_ctx,
                counter,
                input,
                reference,
                length
            ) != 0) {
            return 1;
        }

        if (aes128_ctr_ttable_crypt(
                &ttable_ctx,
                counter,
                input,
                candidate,
                length
            ) != 0 ||
            memcmp(reference, candidate, length) != 0) {
            printf(
                "[FAIL] CTR T-table mismatch at test %u, "
                "length %zu\n",
                test,
                length
            );
            return 1;
        }

        if (aes128_ctr_aesni_1way_crypt(
                &aesni_ctx,
                counter,
                input,
                candidate,
                length
            ) != 0 ||
            memcmp(reference, candidate, length) != 0) {
            printf(
                "[FAIL] CTR AES-NI 1-way mismatch at test %u, "
                "length %zu\n",
                test,
                length
            );
            return 1;
        }

        if (aes128_ctr_aesni_4way_crypt(
                &aesni_ctx,
                counter,
                input,
                candidate,
                length
            ) != 0 ||
            memcmp(reference, candidate, length) != 0) {
            printf(
                "[FAIL] CTR AES-NI 4-way mismatch at test %u, "
                "length %zu\n",
                test,
                length
            );
            return 1;
        }

        if (aes128_ctr_aesni_8way_crypt(
                &aesni_ctx,
                counter,
                input,
                candidate,
                length
            ) != 0 ||
            memcmp(reference, candidate, length) != 0) {
            printf(
                "[FAIL] CTR AES-NI 8-way mismatch at test %u, "
                "length %zu\n",
                test,
                length
            );
            return 1;
        }

        aes128_ctr_aesni_8way_crypt(
            &aesni_ctx,
            counter,
            reference,
            recovered,
            length
        );

        if (memcmp(input, recovered, length) != 0) {
            printf(
                "[FAIL] CTR round trip at test %u, "
                "length %zu\n",
                test,
                length
            );
            return 1;
        }
    }

    printf(
        "[PASS] %d CTR random differential tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int inplace_test(void)
{
    uint8_t key[16];
    uint8_t counter[16];
    uint8_t plaintext[257];
    uint8_t expected[257];
    uint8_t buffer[257];

    aes128_ref_ctx ref_ctx;
    aes128_aesni_ctx aesni_ctx;

    fill_random(key, sizeof(key));
    fill_random(counter, sizeof(counter));
    fill_random(plaintext, sizeof(plaintext));

    aes128_ref_setkey(&ref_ctx, key);
    aes128_aesni_setkey(&aesni_ctx, key);

    aes128_ctr_ref_crypt(
        &ref_ctx,
        counter,
        plaintext,
        expected,
        sizeof(expected)
    );

    memcpy(buffer, plaintext, sizeof(buffer));

    aes128_ctr_aesni_8way_crypt(
        &aesni_ctx,
        counter,
        buffer,
        buffer,
        sizeof(buffer)
    );

    if (memcmp(buffer, expected, sizeof(buffer)) != 0) {
        printf("[FAIL] CTR in-place encryption\n");
        return 1;
    }

    aes128_ctr_aesni_8way_crypt(
        &aesni_ctx,
        counter,
        buffer,
        buffer,
        sizeof(buffer)
    );

    if (memcmp(buffer, plaintext, sizeof(buffer)) != 0) {
        printf("[FAIL] CTR in-place decryption\n");
        return 1;
    }

    printf("[PASS] CTR in-place encryption/decryption\n");
    return 0;
}

static int counter_carry_test(void)
{
    uint8_t key[16] = {0};
    uint8_t counter[16];
    uint8_t input[48] = {0};
    uint8_t reference[48];
    uint8_t candidate[48];

    memset(counter, 0xff, sizeof(counter));
    counter[15] = 0xfe;

    aes128_ref_ctx ref_ctx;
    aes128_aesni_ctx aesni_ctx;

    aes128_ref_setkey(&ref_ctx, key);
    aes128_aesni_setkey(&aesni_ctx, key);

    aes128_ctr_ref_crypt(
        &ref_ctx,
        counter,
        input,
        reference,
        sizeof(input)
    );

    aes128_ctr_aesni_8way_crypt(
        &aesni_ctx,
        counter,
        input,
        candidate,
        sizeof(input)
    );

    if (memcmp(
            reference,
            candidate,
            sizeof(reference)
        ) != 0) {
        printf("[FAIL] CTR counter carry test\n");
        return 1;
    }

    printf("[PASS] CTR 128-bit counter carry\n");
    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes")) {
        printf("[SKIP] AES-NI is not available.\n");
        return 77;
    }
#endif

    int failures = 0;

    printf("========================================\n");
    printf(" AES-128 CTR mode implementation test\n");
    printf("========================================\n");

    failures += standard_vector_test();
    failures += random_differential_test();
    failures += inplace_test();
    failures += counter_carry_test();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All AES-CTR tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d AES-CTR test group(s) failed.\n",
        failures
    );

    return 1;
}
