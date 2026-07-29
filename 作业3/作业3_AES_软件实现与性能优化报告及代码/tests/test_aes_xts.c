#include "modes.h"

#include <openssl/evp.h>

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAX_TEST_LENGTH 4096U

static uint64_t rng_state =
    UINT64_C(0xa54ff53a5f1d36f1);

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

static void ensure_distinct_key_halves(
    uint8_t key[32]
)
{
    if (memcmp(
            &key[0],
            &key[16],
            16
        ) == 0) {
        key[31] ^= 0x01U;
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

static int openssl_xts_crypt(
    int encrypt,
    const uint8_t key[32],
    const uint8_t tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (length > (size_t)INT_MAX) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx =
        EVP_CIPHER_CTX_new();

    if (ctx == NULL) {
        return -1;
    }

    int status;
    int output_length = 0;
    int final_length = 0;

    if (encrypt != 0) {
        status = EVP_EncryptInit_ex(
            ctx,
            EVP_aes_128_xts(),
            NULL,
            key,
            tweak
        );

        if (status == 1) {
            status = EVP_CIPHER_CTX_set_padding(
                ctx,
                0
            );
        }

        if (status == 1) {
            status = EVP_EncryptUpdate(
                ctx,
                output,
                &output_length,
                input,
                (int)length
            );
        }

        if (status == 1) {
            status = EVP_EncryptFinal_ex(
                ctx,
                &output[output_length],
                &final_length
            );
        }
    } else {
        status = EVP_DecryptInit_ex(
            ctx,
            EVP_aes_128_xts(),
            NULL,
            key,
            tweak
        );

        if (status == 1) {
            status = EVP_CIPHER_CTX_set_padding(
                ctx,
                0
            );
        }

        if (status == 1) {
            status = EVP_DecryptUpdate(
                ctx,
                output,
                &output_length,
                input,
                (int)length
            );
        }

        if (status == 1) {
            status = EVP_DecryptFinal_ex(
                ctx,
                &output[output_length],
                &final_length
            );
        }
    }

    EVP_CIPHER_CTX_free(ctx);

    if (status != 1) {
        return -1;
    }

    if (
        (size_t)(output_length + final_length) !=
        length
    ) {
        return -1;
    }

    return 0;
}

static int deterministic_test(void)
{
    uint8_t key[32];
    uint8_t tweak[16];
    uint8_t plaintext[32];

    uint8_t reference[32];
    uint8_t aesni_output[32];
    uint8_t openssl_output[32];
    uint8_t recovered[32];

    for (size_t i = 0; i < sizeof(key); ++i) {
        key[i] = (uint8_t)i;
    }

    memset(tweak, 0, sizeof(tweak));

    for (size_t i = 0;
         i < sizeof(plaintext);
         ++i) {
        plaintext[i] =
            (uint8_t)(0x10U + i);
    }

    aes128_xts_ref_ctx ref_ctx;
    aes128_xts_aesni_ctx aesni_ctx;

    if (aes128_xts_ref_setkey(
            &ref_ctx,
            key
        ) != 0 ||
        aes128_xts_aesni_setkey(
            &aesni_ctx,
            key
        ) != 0) {
        return 1;
    }

    if (aes128_xts_ref_encrypt(
            &ref_ctx,
            tweak,
            plaintext,
            reference,
            sizeof(plaintext)
        ) != 0 ||
        aes128_xts_aesni_encrypt(
            &aesni_ctx,
            tweak,
            plaintext,
            aesni_output,
            sizeof(plaintext)
        ) != 0 ||
        openssl_xts_crypt(
            1,
            key,
            tweak,
            plaintext,
            openssl_output,
            sizeof(plaintext)
        ) != 0) {
        printf("[FAIL] XTS deterministic encryption call\n");
        return 1;
    }

    print_hex("Key:", key, sizeof(key));
    print_hex("Tweak:", tweak, sizeof(tweak));
    print_hex("Plaintext block 1:", plaintext, 16);
    print_hex("Ciphertext block 1:", reference, 16);

    if (memcmp(
            reference,
            aesni_output,
            sizeof(reference)
        ) != 0 ||
        memcmp(
            reference,
            openssl_output,
            sizeof(reference)
        ) != 0) {
        printf("[FAIL] XTS deterministic comparison\n");
        return 1;
    }

    if (aes128_xts_aesni_decrypt(
            &aesni_ctx,
            tweak,
            aesni_output,
            recovered,
            sizeof(recovered)
        ) != 0 ||
        memcmp(
            recovered,
            plaintext,
            sizeof(plaintext)
        ) != 0) {
        printf("[FAIL] XTS deterministic decryption\n");
        return 1;
    }

    printf("[PASS] XTS deterministic OpenSSL comparison\n");
    printf("[PASS] XTS deterministic decryption\n");

    return 0;
}

static int random_differential_test(void)
{
    static const size_t lengths[] = {
        16,17,18,31,32,33,
        47,48,49,
        63,64,65,
        127,128,129,
        255,256,257,
        511,512,513,
        1023,1024,2048,4096
    };

    enum {
        TEST_COUNT = 1000
    };

    uint8_t plaintext[MAX_TEST_LENGTH];

    uint8_t ref_ciphertext[MAX_TEST_LENGTH];
    uint8_t aesni_ciphertext[MAX_TEST_LENGTH];
    uint8_t openssl_ciphertext[MAX_TEST_LENGTH];

    uint8_t ref_recovered[MAX_TEST_LENGTH];
    uint8_t aesni_recovered[MAX_TEST_LENGTH];
    uint8_t openssl_recovered[MAX_TEST_LENGTH];

    for (unsigned test = 0;
         test < TEST_COUNT;
         ++test) {
        uint8_t key[32];
        uint8_t tweak[16];

        const size_t length =
            lengths[
                test %
                (sizeof(lengths) /
                 sizeof(lengths[0]))
            ];

        fill_random(key, sizeof(key));
        ensure_distinct_key_halves(key);

        fill_random(tweak, sizeof(tweak));
        fill_random(plaintext, length);

        aes128_xts_ref_ctx ref_ctx;
        aes128_xts_aesni_ctx aesni_ctx;

        if (aes128_xts_ref_setkey(
                &ref_ctx,
                key
            ) != 0 ||
            aes128_xts_aesni_setkey(
                &aesni_ctx,
                key
            ) != 0) {
            return 1;
        }

        if (aes128_xts_ref_encrypt(
                &ref_ctx,
                tweak,
                plaintext,
                ref_ciphertext,
                length
            ) != 0 ||
            aes128_xts_aesni_encrypt(
                &aesni_ctx,
                tweak,
                plaintext,
                aesni_ciphertext,
                length
            ) != 0 ||
            openssl_xts_crypt(
                1,
                key,
                tweak,
                plaintext,
                openssl_ciphertext,
                length
            ) != 0) {
            printf(
                "[FAIL] XTS encryption call at test %u, "
                "length %zu\n",
                test,
                length
            );

            return 1;
        }

        if (memcmp(
                ref_ciphertext,
                aesni_ciphertext,
                length
            ) != 0 ||
            memcmp(
                ref_ciphertext,
                openssl_ciphertext,
                length
            ) != 0) {
            printf(
                "[FAIL] XTS encryption mismatch at test %u, "
                "length %zu\n",
                test,
                length
            );

            return 1;
        }

        if (aes128_xts_ref_decrypt(
                &ref_ctx,
                tweak,
                ref_ciphertext,
                ref_recovered,
                length
            ) != 0 ||
            aes128_xts_aesni_decrypt(
                &aesni_ctx,
                tweak,
                aesni_ciphertext,
                aesni_recovered,
                length
            ) != 0 ||
            openssl_xts_crypt(
                0,
                key,
                tweak,
                openssl_ciphertext,
                openssl_recovered,
                length
            ) != 0) {
            printf(
                "[FAIL] XTS decryption call at test %u\n",
                test
            );

            return 1;
        }

        if (memcmp(
                plaintext,
                ref_recovered,
                length
            ) != 0 ||
            memcmp(
                plaintext,
                aesni_recovered,
                length
            ) != 0 ||
            memcmp(
                plaintext,
                openssl_recovered,
                length
            ) != 0) {
            printf(
                "[FAIL] XTS round trip at test %u, "
                "length %zu\n",
                test,
                length
            );

            return 1;
        }
    }

    printf(
        "[PASS] %d XTS/OpenSSL differential tests passed.\n",
        TEST_COUNT
    );

    return 0;
}

static int inplace_test(void)
{
    uint8_t key[32];
    uint8_t tweak[16];
    uint8_t plaintext[257];

    uint8_t expected[257];
    uint8_t buffer[257];

    fill_random(key, sizeof(key));
    ensure_distinct_key_halves(key);

    fill_random(tweak, sizeof(tweak));
    fill_random(plaintext, sizeof(plaintext));

    aes128_xts_aesni_ctx ctx;

    if (aes128_xts_aesni_setkey(
            &ctx,
            key
        ) != 0) {
        return 1;
    }

    if (aes128_xts_aesni_encrypt(
            &ctx,
            tweak,
            plaintext,
            expected,
            sizeof(expected)
        ) != 0) {
        return 1;
    }

    memcpy(
        buffer,
        plaintext,
        sizeof(buffer)
    );

    if (aes128_xts_aesni_encrypt(
            &ctx,
            tweak,
            buffer,
            buffer,
            sizeof(buffer)
        ) != 0 ||
        memcmp(
            buffer,
            expected,
            sizeof(buffer)
        ) != 0) {
        printf("[FAIL] XTS in-place encryption\n");
        return 1;
    }

    if (aes128_xts_aesni_decrypt(
            &ctx,
            tweak,
            buffer,
            buffer,
            sizeof(buffer)
        ) != 0 ||
        memcmp(
            buffer,
            plaintext,
            sizeof(buffer)
        ) != 0) {
        printf("[FAIL] XTS in-place decryption\n");
        return 1;
    }

    printf("[PASS] XTS in-place encryption/decryption\n");
    return 0;
}

static int tweak_separation_test(void)
{
    uint8_t key[32];
    uint8_t tweak1[16] = {0};
    uint8_t tweak2[16] = {0};
    uint8_t plaintext[64];

    uint8_t ciphertext1[64];
    uint8_t ciphertext2[64];

    fill_random(key, sizeof(key));
    ensure_distinct_key_halves(key);
    fill_random(plaintext, sizeof(plaintext));

    tweak2[0] = 1;

    aes128_xts_aesni_ctx ctx;

    aes128_xts_aesni_setkey(
        &ctx,
        key
    );

    aes128_xts_aesni_encrypt(
        &ctx,
        tweak1,
        plaintext,
        ciphertext1,
        sizeof(plaintext)
    );

    aes128_xts_aesni_encrypt(
        &ctx,
        tweak2,
        plaintext,
        ciphertext2,
        sizeof(plaintext)
    );

    if (memcmp(
            ciphertext1,
            ciphertext2,
            sizeof(ciphertext1)
        ) == 0) {
        printf("[FAIL] XTS tweak separation\n");
        return 1;
    }

    printf("[PASS] XTS tweak separation\n");
    return 0;
}

static int invalid_length_test(void)
{
    uint8_t key[32];
    uint8_t tweak[16] = {0};
    uint8_t input[16] = {0};
    uint8_t output[16];

    fill_random(key, sizeof(key));
    ensure_distinct_key_halves(key);

    aes128_xts_aesni_ctx ctx;

    aes128_xts_aesni_setkey(
        &ctx,
        key
    );

    for (size_t length = 0;
         length < 16;
         ++length) {
        if (aes128_xts_aesni_encrypt(
                &ctx,
                tweak,
                input,
                output,
                length
            ) != -1) {
            printf(
                "[FAIL] XTS accepted length %zu\n",
                length
            );

            return 1;
        }
    }

    printf("[PASS] XTS rejects data shorter than one block\n");
    return 0;
}

int main(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();

    if (!__builtin_cpu_supports("aes")) {
        printf("[SKIP] AES-NI unavailable.\n");
        return 77;
    }
#endif

    int failures = 0;

    printf("========================================\n");
    printf(" AES-128-XTS implementation test\n");
    printf("========================================\n");

    failures += deterministic_test();
    failures += random_differential_test();
    failures += inplace_test();
    failures += tweak_separation_test();
    failures += invalid_length_test();

    printf("----------------------------------------\n");

    if (failures == 0) {
        printf("[PASS] All AES-XTS tests passed.\n");
        return 0;
    }

    printf(
        "[FAIL] %d AES-XTS test group(s) failed.\n",
        failures
    );

    return 1;
}
