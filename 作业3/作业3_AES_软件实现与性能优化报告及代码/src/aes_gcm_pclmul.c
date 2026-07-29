#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <tmmintrin.h>
#include <wmmintrin.h>

/*
 * 将 GHASH 的大端字节表示转换为 PCLMUL 使用的
 * 小端多项式表示。
 */
/*
 * GHASH 的规范字节表示与 PCLMULQDQ 的多项式位序相反。
 *
 * 不能只反转 16 个字节，还必须反转每个字节中的 8 个比特，
 * 即对完整 128 位值执行 bit reversal。
 *
 * 例如：
 *
 * 规范表示中的最高位 -> PCLMUL 表示中的最低位。
 */
/*
 * 将每个字节内部的比特顺序反转。
 *
 * 注意：
 * - 不反转 16 个字节的位置；
 * - 只对每个字节执行 bit reversal。
 *
 * GHASH 按字节内 MSB -> LSB 的顺序读取多项式系数，
 * 而 PCLMULQDQ 按整数 LSB -> MSB 解释多项式系数。
 *
 * 因此正确转换为：
 *
 * 0x80 -> 0x01
 * 0x40 -> 0x02
 * 0x01 -> 0x80
 */
static __m128i reverse_bits_each_byte(
    __m128i value
)
{
    /*
     * 4-bit bit-reversal 表：
     *
     * 0 -> 0
     * 1 -> 8
     * 2 -> 4
     * 3 -> c
     * ...
     * f -> f
     */
    const __m128i reverse_nibble_table =
        _mm_setr_epi8(
            0x0,0x8,0x4,0xc,
            0x2,0xa,0x6,0xe,
            0x1,0x9,0x5,0xd,
            0x3,0xb,0x7,0xf
        );

    const __m128i nibble_mask =
        _mm_set1_epi8(0x0f);

    /*
     * 提取每个字节的低半字节。
     */
    const __m128i low_nibbles =
        _mm_and_si128(
            value,
            nibble_mask
        );

    /*
     * 提取每个字节的高半字节。
     *
     * _mm_srli_epi16 按 16-bit lane 移位，
     * 随后与 0x0f 掩码即可得到各字节高半字节。
     */
    const __m128i high_nibbles =
        _mm_and_si128(
            _mm_srli_epi16(value, 4),
            nibble_mask
        );

    /*
     * 原低半字节反转后放到结果高半字节；
     * 原高半字节反转后放到结果低半字节。
     */
    const __m128i reversed_low =
        _mm_shuffle_epi8(
            reverse_nibble_table,
            low_nibbles
        );

    const __m128i reversed_high =
        _mm_shuffle_epi8(
            reverse_nibble_table,
            high_nibbles
        );

    return _mm_or_si128(
        _mm_slli_epi16(
            reversed_low,
            4
        ),
        reversed_high
    );
}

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

/*
 * 将 256-bit 无进位乘法结果模以下多项式约减：
 *
 * x^128 + x^7 + x^2 + x + 1
 *
 * 对高 128 位 H：
 *
 * x^128 ≡ x^7 + x^2 + x + 1
 *
 * 因此第一次折叠：
 *
 * H ^ (H << 1) ^ (H << 2) ^ (H << 7)
 *
 * 再对最多 7 位溢出进行第二次折叠。
 */
/*
 * 检查 256 位多项式中的某一位。
 *
 * product[0] 保存最低 64 位，
 * product[3] 保存最高 64 位。
 */
static int product_bit_is_set(
    const uint64_t product[4],
    unsigned bit_index
)
{
    const unsigned word_index =
        bit_index / 64U;

    const unsigned bit_in_word =
        bit_index % 64U;

    return (
        (
            product[word_index] >>
            bit_in_word
        ) &
        UINT64_C(1)
    ) != 0U;
}

/*
 * 翻转 256 位多项式中的某一位。
 */
static void product_toggle_bit(
    uint64_t product[4],
    unsigned bit_index
)
{
    const unsigned word_index =
        bit_index / 64U;

    const unsigned bit_in_word =
        bit_index % 64U;

    product[word_index] ^=
        UINT64_C(1) << bit_in_word;
}

/*
 * 将 256 位无进位乘法结果约减到 128 位。
 *
 * 模多项式：
 *
 * x^128 + x^7 + x^2 + x + 1
 *
 * 对所有 k >= 128：
 *
 * x^k =
 * x^(k-128+7) ^
 * x^(k-128+2) ^
 * x^(k-128+1) ^
 * x^(k-128)
 *
 * 这里使用明确的多项式长除法。
 * 它比完全 SIMD 化的约减慢，但容易验证，
 * 适合作为正确的第一版 PCLMUL 实现。
 */
static __m128i reduce_product(
    __m128i low_product,
    __m128i high_product
)
{
    uint64_t product[4];

    _mm_storeu_si128(
        (__m128i *)(void *)&product[0],
        low_product
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&product[2],
        high_product
    );

    /*
     * 从 x^255 开始向 x^128 逐项消去。
     *
     * 写成 bit_index-- > 128U，
     * 循环体实际依次处理 255...128。
     */
    for (unsigned bit_index = 256U;
         bit_index-- > 128U;) {
        if (!product_bit_is_set(
                product,
                bit_index
            )) {
            continue;
        }

        /*
         * 消去当前的 x^bit_index。
         */
        product_toggle_bit(
            product,
            bit_index
        );

        const unsigned base =
            bit_index - 128U;

        product_toggle_bit(
            product,
            base
        );

        product_toggle_bit(
            product,
            base + 1U
        );

        product_toggle_bit(
            product,
            base + 2U
        );

        product_toggle_bit(
            product,
            base + 7U
        );
    }

    return _mm_loadu_si128(
        (const __m128i *)(const void *)
            &product[0]
    );
}

/*
 * PCLMULQDQ GHASH 乘法。
 *
 * 输入在乘法前对每个字节内部进行 bit reversal，
 * 得到 PCLMUL 使用的小端多项式表示。
 *
 * 使用 Karatsuba：
 *
 * z0 = A_low * B_low
 * z2 = A_high * B_high
 * z1 = (A_low ^ A_high) *
 *      (B_low ^ B_high) ^ z0 ^ z2
 *
 * 共执行 3 次 PCLMULQDQ。
 */
static void ghash_multiply_pclmul(
    const uint8_t x[16],
    const uint8_t y[16],
    uint8_t output[16]
)
{
    __m128i a =
        _mm_loadu_si128(
            (const __m128i *)(const void *)x
        );

    __m128i b =
        _mm_loadu_si128(
            (const __m128i *)(const void *)y
        );

    a = reverse_bits_each_byte(a);
    b = reverse_bits_each_byte(b);

    const __m128i z0 =
        _mm_clmulepi64_si128(a, b, 0x00);

    const __m128i z2 =
        _mm_clmulepi64_si128(a, b, 0x11);

    const __m128i a_swapped =
        _mm_shuffle_epi32(a, 0x4e);

    const __m128i b_swapped =
        _mm_shuffle_epi32(b, 0x4e);

    const __m128i a_cross =
        _mm_xor_si128(a, a_swapped);

    const __m128i b_cross =
        _mm_xor_si128(b, b_swapped);

    __m128i z1 =
        _mm_clmulepi64_si128(
            a_cross,
            b_cross,
            0x00
        );

    z1 = _mm_xor_si128(z1, z0);
    z1 = _mm_xor_si128(z1, z2);

    const __m128i low_product =
        _mm_xor_si128(
            z0,
            _mm_slli_si128(z1, 8)
        );

    const __m128i high_product =
        _mm_xor_si128(
            z2,
            _mm_srli_si128(z1, 8)
        );

    __m128i reduced =
        reduce_product(
            low_product,
            high_product
        );

    reduced = reverse_bits_each_byte(reduced);

    _mm_storeu_si128(
        (__m128i *)(void *)output,
        reduced
    );
}


/*
 * 测试接口：直接调用一次 PCLMUL GHASH 乘法。
 */
void aes128_ghash_pclmul_multiply_test(
    const uint8_t x[16],
    const uint8_t h[16],
    uint8_t output[16]
)
{
    ghash_multiply_pclmul(
        x,
        h,
        output
    );
}

static void ghash_update_pclmul(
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

        ghash_multiply_pclmul(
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

        ghash_multiply_pclmul(
            state,
            hash_subkey,
            product
        );

        memcpy(state, product, 16);
    }
}

static int calculate_ghash_pclmul(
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
        ghash_update_pclmul(
            state,
            hash_subkey,
            aad,
            aad_length
        );
    }

    if (ciphertext_length > 0U) {
        ghash_update_pclmul(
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

    ghash_multiply_pclmul(
        state,
        hash_subkey,
        output
    );

    return 0;
}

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

    const uint64_t length64 =
        (uint64_t)length;

    const uint64_t block_count =
        length64 / 16U +
        (length64 % 16U != 0U ? 1U : 0U);

    if (block_count >
        UINT64_C(0xfffffffe)) {
        return -1;
    }

    return 0;
}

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

int aes128_gcm_pclmul_encrypt(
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

    if (calculate_ghash_pclmul(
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

int aes128_gcm_pclmul_decrypt(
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

    if (calculate_ghash_pclmul(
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
