#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <tmmintrin.h>

/*
 * 本版本仍使用标量 S-box。
 *
 * Shuffle 优化集中在：
 * 1. ShiftRows；
 * 2. MixColumns；
 * 3. AddRoundKey；
 * 4. 128 位状态装载和存储。
 */
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,
    0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,
    0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,
    0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,
    0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,
    0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,
    0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,
    0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,
    0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,
    0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,
    0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,
    0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,
    0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,
    0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,
    0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,
    0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,
    0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t rcon[10] = {
    0x01,0x02,0x04,0x08,0x10,
    0x20,0x40,0x80,0x1b,0x36
};

/*
 * AES 状态采用列优先布局：
 *
 *  0  4  8 12
 *  1  5  9 13
 *  2  6 10 14
 *  3  7 11 15
 *
 * ShiftRows 后的字节来源索引。
 */
static const uint8_t shift_rows_mask[16] = {
     0,  5, 10, 15,
     4,  9, 14,  3,
     8, 13,  2,  7,
    12,  1,  6, 11
};

/*
 * 每个 4 字节列内部循环左移 1 字节：
 *
 * [a0,a1,a2,a3] -> [a1,a2,a3,a0]
 */
static const uint8_t rotate1_mask[16] = {
     1,  2,  3,  0,
     5,  6,  7,  4,
     9, 10, 11,  8,
    13, 14, 15, 12
};

/* 每列循环左移 2 字节。 */
static const uint8_t rotate2_mask[16] = {
     2,  3,  0,  1,
     6,  7,  4,  5,
    10, 11,  8,  9,
    14, 15, 12, 13
};

/* 每列循环左移 3 字节。 */
static const uint8_t rotate3_mask[16] = {
     3,  0,  1,  2,
     7,  4,  5,  6,
    11,  8,  9, 10,
    15, 12, 13, 14
};

/*
 * 标量 SubBytes。
 *
 * 先将 SIMD 状态保存到字节数组，
 * 再进行普通 S-box 替换。
 */
static __m128i sub_bytes_scalar(__m128i state)
{
    uint8_t bytes[16];

    _mm_storeu_si128(
        (__m128i *)(void *)bytes,
        state
    );

    for (size_t i = 0; i < 16; ++i) {
        bytes[i] = sbox[bytes[i]];
    }

    return _mm_loadu_si128(
        (const __m128i *)(const void *)bytes
    );
}

/*
 * 使用 PSHUFB 完成 ShiftRows。
 */
static __m128i shift_rows_shuffle(__m128i state)
{
    const __m128i mask =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                shift_rows_mask
        );

    return _mm_shuffle_epi8(state, mask);
}

/*
 * SIMD 字节并行 xtime。
 *
 * 对 16 个字节同时计算 GF(2^8) 中乘以 0x02。
 *
 * doubled = x << 1 mod 256
 *
 * 如果原字节最高位为 1，则再异或 0x1b。
 */
static __m128i xtime_bytes(__m128i value)
{
    const __m128i zero =
        _mm_setzero_si128();

    const __m128i reduction_constant =
        _mm_set1_epi8(0x1b);

    /*
     * 有符号字节小于 0，表示最高位为 1。
     * 结果每个字节为 0xff 或 0x00。
     */
    const __m128i high_bit_mask =
        _mm_cmplt_epi8(value, zero);

    /*
     * _mm_add_epi8 按字节模 256 相加，
     * 等价于每个字节左移一位并丢弃进位。
     */
    const __m128i doubled =
        _mm_add_epi8(value, value);

    const __m128i reduction =
        _mm_and_si128(
            high_bit_mask,
            reduction_constant
        );

    return _mm_xor_si128(
        doubled,
        reduction
    );
}

/*
 * 使用 Shuffle 和 SIMD 字节运算实现 MixColumns。
 *
 * 对于一列 [a0,a1,a2,a3]：
 *
 * t = a0 ^ a1 ^ a2 ^ a3
 *
 * b0 = a0 ^ t ^ xtime(a0 ^ a1)
 * b1 = a1 ^ t ^ xtime(a1 ^ a2)
 * b2 = a2 ^ t ^ xtime(a2 ^ a3)
 * b3 = a3 ^ t ^ xtime(a3 ^ a0)
 */
static __m128i mix_columns_shuffle(__m128i state)
{
    const __m128i mask1 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                rotate1_mask
        );

    const __m128i mask2 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                rotate2_mask
        );

    const __m128i mask3 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                rotate3_mask
        );

    const __m128i rotate1 =
        _mm_shuffle_epi8(state, mask1);

    const __m128i rotate2 =
        _mm_shuffle_epi8(state, mask2);

    const __m128i rotate3 =
        _mm_shuffle_epi8(state, mask3);

    /*
     * 将每列的 a0^a1^a2^a3
     * 广播到该列的四个位置。
     */
    __m128i column_xor =
        _mm_xor_si128(state, rotate1);

    column_xor =
        _mm_xor_si128(
            column_xor,
            rotate2
        );

    column_xor =
        _mm_xor_si128(
            column_xor,
            rotate3
        );

    const __m128i adjacent_xor =
        _mm_xor_si128(state, rotate1);

    const __m128i multiplied =
        xtime_bytes(adjacent_xor);

    return _mm_xor_si128(
        _mm_xor_si128(
            state,
            column_xor
        ),
        multiplied
    );
}

/*
 * AES-128 密钥扩展。
 *
 * 输出格式与基础版本相同：
 * 176 个连续字节。
 */
int aes128_shuffle_setkey(
    aes128_shuffle_ctx *ctx,
    const uint8_t key[16]
)
{
    if (ctx == NULL || key == NULL) {
        return -1;
    }

    memcpy(ctx->round_keys, key, 16);

    size_t generated = 16;
    size_t rcon_index = 0;
    uint8_t temp[4];

    while (generated <
           AES128_EXPANDED_KEY_SIZE) {
        memcpy(
            temp,
            &ctx->round_keys[generated - 4],
            sizeof(temp)
        );

        if ((generated % 16U) == 0U) {
            const uint8_t first = temp[0];

            temp[0] = sbox[temp[1]];
            temp[1] = sbox[temp[2]];
            temp[2] = sbox[temp[3]];
            temp[3] = sbox[first];

            temp[0] ^= rcon[rcon_index];
            ++rcon_index;
        }

        for (size_t i = 0; i < 4; ++i) {
            ctx->round_keys[generated] =
                (uint8_t)(
                    ctx->round_keys[
                        generated - 16
                    ] ^
                    temp[i]
                );

            ++generated;
        }
    }

    return 0;
}

/*
 * AES-128 Shuffle-assisted 单分组加密。
 */
void aes128_shuffle_encrypt_block(
    const aes128_shuffle_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    __m128i state =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                input
        );

    __m128i round_key =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                &ctx->round_keys[0]
        );

    /* 初始 AddRoundKey */
    state = _mm_xor_si128(
        state,
        round_key
    );

    /* 第 1～9 轮 */
    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        state = sub_bytes_scalar(state);
        state = shift_rows_shuffle(state);
        state = mix_columns_shuffle(state);

        round_key =
            _mm_loadu_si128(
                (const __m128i *)(const void *)
                    &ctx->round_keys[16U * round]
            );

        state = _mm_xor_si128(
            state,
            round_key
        );
    }

    /* 最后一轮不执行 MixColumns */
    state = sub_bytes_scalar(state);
    state = shift_rows_shuffle(state);

    round_key =
        _mm_loadu_si128(
            (const __m128i *)(const void *)
                &ctx->round_keys[
                    16U * AES128_ROUNDS
                ]
        );

    state = _mm_xor_si128(
        state,
        round_key
    );

    _mm_storeu_si128(
        (__m128i *)(void *)output,
        state
    );
}
