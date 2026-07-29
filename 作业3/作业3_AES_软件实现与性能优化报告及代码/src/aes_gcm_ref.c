#include "modes.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * 将 64 位整数按大端格式写入字节数组。
 */
static void store_be64(
    uint8_t output[8],
    uint64_t value
)
{
    output[0] = (uint8_t)(value >> 56);
    output[1] = (uint8_t)(value >> 48);
    output[2] = (uint8_t)(value >> 40);
    output[3] = (uint8_t)(value >> 32);
    output[4] = (uint8_t)(value >> 24);
    output[5] = (uint8_t)(value >> 16);
    output[6] = (uint8_t)(value >> 8);
    output[7] = (uint8_t)value;
}

/*
 * GCM 的 inc32。
 *
 * 仅递增计数器最右侧的 32 位，而不是整个 128 位。
 */
static void increment_counter32(
    uint8_t counter[16]
)
{
    for (size_t position = 16;
         position > 12;
         --position) {
        const size_t index = position - 1U;

        counter[index] =
            (uint8_t)(counter[index] + 1U);

        if (counter[index] != 0U) {
            break;
        }
    }
}

static void xor_block(
    uint8_t output[16],
    const uint8_t input[16]
)
{
    for (size_t i = 0; i < 16; ++i) {
        output[i] =
            (uint8_t)(output[i] ^ input[i]);
    }
}

/*
 * 对 128 位大端值执行右移一位。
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

    /*
     * GCM 多项式：
     *
     * x^128 + x^7 + x^2 + x + 1
     *
     * 右移表示下的约减常数为：
     * e1 00 ... 00
     */
    if (least_significant_bit != 0U) {
        value[0] ^= 0xe1U;
    }
}

/*
 * GF(2^128) 基础位乘法。
 *
 * 算法对应 GCM 规范中的逐位乘法，
 * 一次乘法需要 128 次迭代。
 */
static void ghash_multiply_ref(
    const uint8_t x[16],
    const uint8_t y[16],
    uint8_t output[16]
)
{
    uint8_t z[16] = {0};
    uint8_t v[16];

    memcpy(v, y, sizeof(v));

    for (size_t bit_index = 0;
         bit_index < 128;
         ++bit_index) {
        const size_t byte_index =
            bit_index / 8U;

        const unsigned bit_in_byte =
            7U - (unsigned)(bit_index % 8U);

        if (((x[byte_index] >> bit_in_byte) & 1U) != 0U) {
            xor_block(z, v);
        }

        shift_right_one(v);
    }

    memcpy(output, z, 16);
}

/*
 * 对任意长度数据执行 GHASH 更新。
 *
 * 最后不足 16 字节的分组补零。
 */
static void ghash_update(
    uint8_t state[16],
    const uint8_t hash_subkey[16],
    const uint8_t *data,
    size_t length
)
{
    size_t offset = 0;

    while ((length - offset) >= 16U) {
        uint8_t product[16];

        xor_block(
            state,
            &data[offset]
        );

        ghash_multiply_ref(
            state,
            hash_subkey,
            product
        );

        memcpy(state, product, 16);
        offset += 16U;
    }

    if (offset < length) {
        uint8_t final_block[16] = {0};
        uint8_t product[16];

        memcpy(
            final_block,
            &data[offset],
            length - offset
        );

        xor_block(state, final_block);

        ghash_multiply_ref(
            state,
            hash_subkey,
            product
        );

        memcpy(state, product, 16);
    }
}

/*
 * 计算：
 *
 * GHASH_H(A || pad || C || pad || len(A) || len(C))
 */
static int calculate_ghash(
    const uint8_t hash_subkey[16],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    uint8_t output[16]
)
{
    if (aad_length > UINT64_MAX / 8U ||
        ciphertext_length > UINT64_MAX / 8U) {
        return -1;
    }

    uint8_t state[16] = {0};
    uint8_t length_block[16];

    if (aad_length > 0U) {
        ghash_update(
            state,
            hash_subkey,
            aad,
            aad_length
        );
    }

    if (ciphertext_length > 0U) {
        ghash_update(
            state,
            hash_subkey,
            ciphertext,
            ciphertext_length
        );
    }

    store_be64(
        &length_block[0],
        (uint64_t)aad_length * 8U
    );

    store_be64(
        &length_block[8],
        (uint64_t)ciphertext_length * 8U
    );

    xor_block(state, length_block);

    ghash_multiply_ref(
        state,
        hash_subkey,
        output
    );

    return 0;
}

/*
 * 使用 AES-NI 实现 GCTR。
 *
 * counter 参数是首个实际使用的计数器值。
 */
static void gctr_aesni(
    const aes128_aesni_ctx *ctx,
    uint8_t counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    size_t offset = 0;
    uint8_t keystream[16];

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        for (size_t i = 0; i < 16; ++i) {
            output[offset + i] =
                (uint8_t)(
                    input[offset + i] ^
                    keystream[i]
                );
        }

        increment_counter32(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        for (size_t i = 0;
             i < length - offset;
             ++i) {
            output[offset + i] =
                (uint8_t)(
                    input[offset + i] ^
                    keystream[i]
                );
        }
    }
}

static int validate_parameters(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *input,
    uint8_t *output,
    size_t length,
    const uint8_t tag[16]
)
{
    if (ctx == NULL ||
        iv == NULL ||
        tag == NULL) {
        return -1;
    }

    if (aad_length > 0U && aad == NULL) {
        return -1;
    }

    if (length > 0U &&
        (input == NULL || output == NULL)) {
        return -1;
    }

    /*
     * GCM 最多允许 2^32 - 2 个数据计数器分组。
     */
    const uint64_t block_count =
        ((uint64_t)length + 15U) / 16U;

    if (block_count >
        UINT64_C(0xfffffffe)) {
        return -1;
    }

    return 0;
}

/*
 * 常数时间标签比较。
 */
static int constant_time_tag_equal(
    const uint8_t left[16],
    const uint8_t right[16]
)
{
    uint8_t difference = 0;

    for (size_t i = 0; i < 16; ++i) {
        difference |=
            (uint8_t)(left[i] ^ right[i]);
    }

    return difference == 0U;
}

int aes128_gcm_ref_encrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t plaintext_length,
    uint8_t tag[16]
)
{
    if (validate_parameters(
            ctx,
            iv,
            aad,
            aad_length,
            plaintext,
            ciphertext,
            plaintext_length,
            tag
        ) != 0) {
        return -1;
    }

    uint8_t zero_block[16] = {0};
    uint8_t hash_subkey[16];

    /*
     * H = AES_K(0^128)
     */
    aes128_aesni_encrypt_block(
        ctx,
        zero_block,
        hash_subkey
    );

    /*
     * 96-bit IV：
     *
     * J0 = IV || 0x00000001
     */
    uint8_t j0[16];

    memcpy(j0, iv, 12);

    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;

    uint8_t counter[16];

    memcpy(counter, j0, 16);
    increment_counter32(counter);

    if (plaintext_length > 0U) {
        gctr_aesni(
            ctx,
            counter,
            plaintext,
            ciphertext,
            plaintext_length
        );
    }

    uint8_t authentication_state[16];

    if (calculate_ghash(
            hash_subkey,
            aad,
            aad_length,
            ciphertext,
            plaintext_length,
            authentication_state
        ) != 0) {
        return -1;
    }

    uint8_t encrypted_j0[16];

    aes128_aesni_encrypt_block(
        ctx,
        j0,
        encrypted_j0
    );

    for (size_t i = 0; i < 16; ++i) {
        tag[i] =
            (uint8_t)(
                encrypted_j0[i] ^
                authentication_state[i]
            );
    }

    return 0;
}

int aes128_gcm_ref_decrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t ciphertext_length,
    const uint8_t tag[16]
)
{
    if (validate_parameters(
            ctx,
            iv,
            aad,
            aad_length,
            ciphertext,
            plaintext,
            ciphertext_length,
            tag
        ) != 0) {
        return -1;
    }

    uint8_t zero_block[16] = {0};
    uint8_t hash_subkey[16];

    aes128_aesni_encrypt_block(
        ctx,
        zero_block,
        hash_subkey
    );

    uint8_t j0[16];

    memcpy(j0, iv, 12);

    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;

    uint8_t authentication_state[16];

    if (calculate_ghash(
            hash_subkey,
            aad,
            aad_length,
            ciphertext,
            ciphertext_length,
            authentication_state
        ) != 0) {
        return -1;
    }

    uint8_t encrypted_j0[16];
    uint8_t expected_tag[16];

    aes128_aesni_encrypt_block(
        ctx,
        j0,
        encrypted_j0
    );

    for (size_t i = 0; i < 16; ++i) {
        expected_tag[i] =
            (uint8_t)(
                encrypted_j0[i] ^
                authentication_state[i]
            );
    }

    /*
     * 先认证，认证成功后才输出明文。
     */
    if (!constant_time_tag_equal(
            expected_tag,
            tag
        )) {
        if (ciphertext_length > 0U) {
            memset(
                plaintext,
                0,
                ciphertext_length
            );
        }

        return -2;
    }

    uint8_t counter[16];

    memcpy(counter, j0, 16);
    increment_counter32(counter);

    if (ciphertext_length > 0U) {
        gctr_aesni(
            ctx,
            counter,
            ciphertext,
            plaintext,
            ciphertext_length
        );
    }

    return 0;
}
