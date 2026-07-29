#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef void (*block_crypt_function)(
    const void *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);

static void ref_encrypt_wrapper(
    const void *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    aes128_ref_encrypt_block(
        (const aes128_ref_ctx *)ctx,
        input,
        output
    );
}

static void ref_decrypt_wrapper(
    const void *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    aes128_ref_decrypt_block(
        (const aes128_ref_ctx *)ctx,
        input,
        output
    );
}

static void aesni_encrypt_wrapper(
    const void *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    aes128_aesni_encrypt_block(
        (const aes128_aesni_ctx *)ctx,
        input,
        output
    );
}

static void aesni_decrypt_wrapper(
    const void *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    aes128_aesni_decrypt_block(
        (const aes128_aesni_ctx *)ctx,
        input,
        output
    );
}

static void xor_block(
    const uint8_t left[16],
    const uint8_t right[16],
    uint8_t output[16]
)
{
    for (size_t i = 0; i < 16; ++i) {
        output[i] =
            (uint8_t)(left[i] ^ right[i]);
    }
}

/*
 * XTS 中的 tweak 被解释为小端 GF(2^128) 元素。
 *
 * 乘以 α：
 *
 * tweak <- x * tweak mod
 *          (x^128 + x^7 + x^2 + x + 1)
 *
 * 约减常数为 0x87，作用于最低字节。
 */
static void xts_multiply_alpha(
    uint8_t tweak[16]
)
{
    uint8_t carry = 0;

    for (size_t i = 0; i < 16; ++i) {
        const uint8_t next_carry =
            (uint8_t)(tweak[i] >> 7);

        tweak[i] =
            (uint8_t)(
                (uint8_t)(tweak[i] << 1) |
                carry
            );

        carry = next_carry;
    }

    if (carry != 0U) {
        tweak[0] ^= 0x87U;
    }
}

static void xts_crypt_full_block(
    const void *data_ctx,
    block_crypt_function data_crypt,
    const uint8_t tweak[16],
    const uint8_t input[16],
    uint8_t output[16]
)
{
    uint8_t temporary[16];

    xor_block(
        input,
        tweak,
        temporary
    );

    data_crypt(
        data_ctx,
        temporary,
        temporary
    );

    xor_block(
        temporary,
        tweak,
        output
    );
}

static int validate_xts_parameters(
    const void *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (ctx == NULL ||
        data_unit_tweak == NULL ||
        input == NULL ||
        output == NULL) {
        return -1;
    }

    /*
     * XTS ciphertext stealing 至少需要一个完整分组。
     */
    if (length < 16U) {
        return -1;
    }

    return 0;
}

static int xts_encrypt_generic(
    const void *data_ctx,
    const void *tweak_ctx,
    block_crypt_function data_encrypt,
    block_crypt_function tweak_encrypt,
    const uint8_t data_unit_tweak[16],
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t length
)
{
    uint8_t tweak[16];

    tweak_encrypt(
        tweak_ctx,
        data_unit_tweak,
        tweak
    );

    const size_t complete_blocks =
        length / 16U;

    const size_t partial_length =
        length % 16U;

    /*
     * 没有部分分组时，直接逐分组执行 XEX。
     */
    if (partial_length == 0U) {
        for (size_t block = 0;
             block < complete_blocks;
             ++block) {
            const size_t offset =
                block * 16U;

            uint8_t input_block[16];

            memcpy(
                input_block,
                &plaintext[offset],
                16
            );

            xts_crypt_full_block(
                data_ctx,
                data_encrypt,
                tweak,
                input_block,
                &ciphertext[offset]
            );

            xts_multiply_alpha(tweak);
        }

        return 0;
    }

    /*
     * 有部分分组时，先处理最后一个完整分组之前的分组。
     */
    for (size_t block = 0;
         block + 1U < complete_blocks;
         ++block) {
        const size_t offset =
            block * 16U;

        uint8_t input_block[16];

        memcpy(
            input_block,
            &plaintext[offset],
            16
        );

        xts_crypt_full_block(
            data_ctx,
            data_encrypt,
            tweak,
            input_block,
            &ciphertext[offset]
        );

        xts_multiply_alpha(tweak);
    }

    const size_t final_full_offset =
        (complete_blocks - 1U) * 16U;

    const size_t partial_offset =
        complete_blocks * 16U;

    /*
     * 先保存输入，确保支持 input == output。
     */
    uint8_t final_plaintext_block[16];
    uint8_t partial_plaintext[16] = {0};

    memcpy(
        final_plaintext_block,
        &plaintext[final_full_offset],
        16
    );

    memcpy(
        partial_plaintext,
        &plaintext[partial_offset],
        partial_length
    );

    /*
     * CC = XTS-Encrypt(P_m, T_m)
     */
    uint8_t cc[16];

    xts_crypt_full_block(
        data_ctx,
        data_encrypt,
        tweak,
        final_plaintext_block,
        cc
    );

    /*
     * 部分密文等于 CC 的前 r 字节。
     */
    memcpy(
        &ciphertext[partial_offset],
        cc,
        partial_length
    );

    /*
     * PP = P_* || CC[r..15]
     */
    uint8_t pp[16];

    memcpy(
        pp,
        partial_plaintext,
        partial_length
    );

    memcpy(
        &pp[partial_length],
        &cc[partial_length],
        16U - partial_length
    );

    /*
     * 最后完整密文使用下一个 tweak。
     */
    xts_multiply_alpha(tweak);

    xts_crypt_full_block(
        data_ctx,
        data_encrypt,
        tweak,
        pp,
        &ciphertext[final_full_offset]
    );

    return 0;
}

static int xts_decrypt_generic(
    const void *data_ctx,
    const void *tweak_ctx,
    block_crypt_function data_decrypt,
    block_crypt_function tweak_encrypt,
    const uint8_t data_unit_tweak[16],
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t length
)
{
    uint8_t tweak[16];

    tweak_encrypt(
        tweak_ctx,
        data_unit_tweak,
        tweak
    );

    const size_t complete_blocks =
        length / 16U;

    const size_t partial_length =
        length % 16U;

    if (partial_length == 0U) {
        for (size_t block = 0;
             block < complete_blocks;
             ++block) {
            const size_t offset =
                block * 16U;

            uint8_t input_block[16];

            memcpy(
                input_block,
                &ciphertext[offset],
                16
            );

            xts_crypt_full_block(
                data_ctx,
                data_decrypt,
                tweak,
                input_block,
                &plaintext[offset]
            );

            xts_multiply_alpha(tweak);
        }

        return 0;
    }

    for (size_t block = 0;
         block + 1U < complete_blocks;
         ++block) {
        const size_t offset =
            block * 16U;

        uint8_t input_block[16];

        memcpy(
            input_block,
            &ciphertext[offset],
            16
        );

        xts_crypt_full_block(
            data_ctx,
            data_decrypt,
            tweak,
            input_block,
            &plaintext[offset]
        );

        xts_multiply_alpha(tweak);
    }

    const size_t final_full_offset =
        (complete_blocks - 1U) * 16U;

    const size_t partial_offset =
        complete_blocks * 16U;

    uint8_t final_ciphertext_block[16];
    uint8_t partial_ciphertext[16] = {0};

    memcpy(
        final_ciphertext_block,
        &ciphertext[final_full_offset],
        16
    );

    memcpy(
        partial_ciphertext,
        &ciphertext[partial_offset],
        partial_length
    );

    /*
     * PP 使用最后完整密文和下一个 tweak 解密。
     */
    uint8_t next_tweak[16];

    memcpy(
        next_tweak,
        tweak,
        16
    );

    xts_multiply_alpha(next_tweak);

    uint8_t pp[16];

    xts_crypt_full_block(
        data_ctx,
        data_decrypt,
        next_tweak,
        final_ciphertext_block,
        pp
    );

    /*
     * 部分明文为 PP 的前 r 字节。
     */
    memcpy(
        &plaintext[partial_offset],
        pp,
        partial_length
    );

    /*
     * 重建 CC：
     *
     * CC = C_* || PP[r..15]
     */
    uint8_t cc[16];

    memcpy(
        cc,
        partial_ciphertext,
        partial_length
    );

    memcpy(
        &cc[partial_length],
        &pp[partial_length],
        16U - partial_length
    );

    xts_crypt_full_block(
        data_ctx,
        data_decrypt,
        tweak,
        cc,
        &plaintext[final_full_offset]
    );

    return 0;
}

int aes128_xts_ref_setkey(
    aes128_xts_ref_ctx *ctx,
    const uint8_t combined_key[32]
)
{
    if (ctx == NULL ||
        combined_key == NULL) {
        return -1;
    }

    if (aes128_ref_setkey(
            &ctx->data_ctx,
            &combined_key[0]
        ) != 0 ||
        aes128_ref_setkey(
            &ctx->tweak_ctx,
            &combined_key[16]
        ) != 0) {
        return -1;
    }

    return 0;
}

int aes128_xts_aesni_setkey(
    aes128_xts_aesni_ctx *ctx,
    const uint8_t combined_key[32]
)
{
    if (ctx == NULL ||
        combined_key == NULL) {
        return -1;
    }

    if (aes128_aesni_setkey(
            &ctx->data_ctx,
            &combined_key[0]
        ) != 0 ||
        aes128_aesni_setkey(
            &ctx->tweak_ctx,
            &combined_key[16]
        ) != 0) {
        return -1;
    }

    return 0;
}

int aes128_xts_ref_encrypt(
    const aes128_xts_ref_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t length
)
{
    if (validate_xts_parameters(
            ctx,
            data_unit_tweak,
            plaintext,
            ciphertext,
            length
        ) != 0) {
        return -1;
    }

    return xts_encrypt_generic(
        &ctx->data_ctx,
        &ctx->tweak_ctx,
        ref_encrypt_wrapper,
        ref_encrypt_wrapper,
        data_unit_tweak,
        plaintext,
        ciphertext,
        length
    );
}

int aes128_xts_ref_decrypt(
    const aes128_xts_ref_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t length
)
{
    if (validate_xts_parameters(
            ctx,
            data_unit_tweak,
            ciphertext,
            plaintext,
            length
        ) != 0) {
        return -1;
    }

    return xts_decrypt_generic(
        &ctx->data_ctx,
        &ctx->tweak_ctx,
        ref_decrypt_wrapper,
        ref_encrypt_wrapper,
        data_unit_tweak,
        ciphertext,
        plaintext,
        length
    );
}

int aes128_xts_aesni_encrypt(
    const aes128_xts_aesni_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t length
)
{
    if (validate_xts_parameters(
            ctx,
            data_unit_tweak,
            plaintext,
            ciphertext,
            length
        ) != 0) {
        return -1;
    }

    return xts_encrypt_generic(
        &ctx->data_ctx,
        &ctx->tweak_ctx,
        aesni_encrypt_wrapper,
        aesni_encrypt_wrapper,
        data_unit_tweak,
        plaintext,
        ciphertext,
        length
    );
}

int aes128_xts_aesni_decrypt(
    const aes128_xts_aesni_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t length
)
{
    if (validate_xts_parameters(
            ctx,
            data_unit_tweak,
            ciphertext,
            plaintext,
            length
        ) != 0) {
        return -1;
    }

    return xts_decrypt_generic(
        &ctx->data_ctx,
        &ctx->tweak_ctx,
        aesni_decrypt_wrapper,
        aesni_encrypt_wrapper,
        data_unit_tweak,
        ciphertext,
        plaintext,
        length
    );
}
