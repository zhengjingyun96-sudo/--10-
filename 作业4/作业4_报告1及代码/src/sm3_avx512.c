#include "sm3.h"

#include <immintrin.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * SM3 每轮所用常量已经提前完成：
 *
 * T_j <<< (j mod 32)
 *
 * 这样避免在每轮中执行标量动态循环移位。
 */
static const uint32_t sm3_round_constants[64] = {
    UINT32_C(0x79cc4519),
    UINT32_C(0xf3988a32),
    UINT32_C(0xe7311465),
    UINT32_C(0xce6228cb),
    UINT32_C(0x9cc45197),
    UINT32_C(0x3988a32f),
    UINT32_C(0x7311465e),
    UINT32_C(0xe6228cbc),

    UINT32_C(0xcc451979),
    UINT32_C(0x988a32f3),
    UINT32_C(0x311465e7),
    UINT32_C(0x6228cbce),
    UINT32_C(0xc451979c),
    UINT32_C(0x88a32f39),
    UINT32_C(0x11465e73),
    UINT32_C(0x228cbce6),

    UINT32_C(0x9d8a7a87),
    UINT32_C(0x3b14f50f),
    UINT32_C(0x7629ea1e),
    UINT32_C(0xec53d43c),
    UINT32_C(0xd8a7a879),
    UINT32_C(0xb14f50f3),
    UINT32_C(0x629ea1e7),
    UINT32_C(0xc53d43ce),

    UINT32_C(0x8a7a879d),
    UINT32_C(0x14f50f3b),
    UINT32_C(0x29ea1e76),
    UINT32_C(0x53d43cec),
    UINT32_C(0xa7a879d8),
    UINT32_C(0x4f50f3b1),
    UINT32_C(0x9ea1e762),
    UINT32_C(0x3d43cec5),

    UINT32_C(0x7a879d8a),
    UINT32_C(0xf50f3b14),
    UINT32_C(0xea1e7629),
    UINT32_C(0xd43cec53),
    UINT32_C(0xa879d8a7),
    UINT32_C(0x50f3b14f),
    UINT32_C(0xa1e7629e),
    UINT32_C(0x43cec53d),

    UINT32_C(0x879d8a7a),
    UINT32_C(0x0f3b14f5),
    UINT32_C(0x1e7629ea),
    UINT32_C(0x3cec53d4),
    UINT32_C(0x79d8a7a8),
    UINT32_C(0xf3b14f50),
    UINT32_C(0xe7629ea1),
    UINT32_C(0xcec53d43),

    UINT32_C(0x9d8a7a87),
    UINT32_C(0x3b14f50f),
    UINT32_C(0x7629ea1e),
    UINT32_C(0xec53d43c),
    UINT32_C(0xd8a7a879),
    UINT32_C(0xb14f50f3),
    UINT32_C(0x629ea1e7),
    UINT32_C(0xc53d43ce),

    UINT32_C(0x8a7a879d),
    UINT32_C(0x14f50f3b),
    UINT32_C(0x29ea1e76),
    UINT32_C(0x53d43cec),
    UINT32_C(0xa7a879d8),
    UINT32_C(0x4f50f3b1),
    UINT32_C(0x9ea1e762),
    UINT32_C(0x3d43cec5)
};

static uint32_t load_be32(
    const uint8_t input[4]
)
{
    return
        ((uint32_t)input[0] << 24) |
        ((uint32_t)input[1] << 16) |
        ((uint32_t)input[2] << 8) |
        (uint32_t)input[3];
}

static void store_be32(
    uint8_t output[4],
    uint32_t value
)
{
    output[0] = (uint8_t)(value >> 24);
    output[1] = (uint8_t)(value >> 16);
    output[2] = (uint8_t)(value >> 8);
    output[3] = (uint8_t)value;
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

static __m512i rotate_left_7(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 7),
        _mm512_srli_epi32(value, 25)
    );
}

static __m512i rotate_left_9(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 9),
        _mm512_srli_epi32(value, 23)
    );
}

static __m512i rotate_left_12(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 12),
        _mm512_srli_epi32(value, 20)
    );
}

static __m512i rotate_left_15(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 15),
        _mm512_srli_epi32(value, 17)
    );
}

static __m512i rotate_left_17(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 17),
        _mm512_srli_epi32(value, 15)
    );
}

static __m512i rotate_left_19(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 19),
        _mm512_srli_epi32(value, 13)
    );
}

static __m512i rotate_left_23(
    __m512i value
)
{
    return _mm512_or_si512(
        _mm512_slli_epi32(value, 23),
        _mm512_srli_epi32(value, 9)
    );
}

static __m512i permutation_p0(
    __m512i value
)
{
    return _mm512_xor_si512(
        value,
        _mm512_xor_si512(
            rotate_left_9(value),
            rotate_left_17(value)
        )
    );
}

static __m512i permutation_p1(
    __m512i value
)
{
    return _mm512_xor_si512(
        value,
        _mm512_xor_si512(
            rotate_left_15(value),
            rotate_left_23(value)
        )
    );
}

/*
 * 同时压缩 16 个 SM3 分组。
 *
 * state[0] 的 16 个 lane 分别保存 16 条消息的 A 状态；
 * state[1] 的 16 个 lane 分别保存 16 条消息的 B 状态；
 * 其余状态同理。
 *
 * block 指针、lane 索引和循环计数由通用寄存器管理；
 * 状态和消息扩展使用 YMM SIMD 寄存器。
 */
static void sm3_compress_x16_avx512(
    __m512i state[8],
    const uint8_t *blocks[16]
)
{
    __m512i words[68];

    /*
     * 将 16 条消息的同一消息字收集到一个 YMM 寄存器中。
     */
    for (size_t word = 0U;
         word < 16U;
         ++word) {
        uint32_t lanes[16];

        for (size_t lane = 0U;
             lane < 16U;
             ++lane) {
            lanes[lane] =
                load_be32(
                    &blocks[lane][word * 4U]
                );
        }

        words[word] =
            _mm512_loadu_si512(
                (const void *)lanes
            );
    }

    /*
     * W16 ... W67。
     */
    for (size_t word = 16U;
         word < 68U;
         ++word) {
        const __m512i temporary =
            _mm512_xor_si512(
                _mm512_xor_si512(
                    words[word - 16U],
                    words[word - 9U]
                ),
                rotate_left_15(
                    words[word - 3U]
                )
            );

        words[word] =
            _mm512_xor_si512(
                _mm512_xor_si512(
                    permutation_p1(temporary),
                    rotate_left_7(
                        words[word - 13U]
                    )
                ),
                words[word - 6U]
            );
    }

    __m512i a = state[0];
    __m512i b = state[1];
    __m512i c = state[2];
    __m512i d = state[3];
    __m512i e = state[4];
    __m512i f = state[5];
    __m512i g = state[6];
    __m512i h = state[7];

    for (size_t round = 0U;
         round < 64U;
         ++round) {
        const __m512i rotated_a =
            rotate_left_12(a);

        const __m512i round_constant =
            _mm512_set1_epi32(
                (int)sm3_round_constants[round]
            );

        const __m512i ss1 =
            rotate_left_7(
                _mm512_add_epi32(
                    _mm512_add_epi32(
                        rotated_a,
                        e
                    ),
                    round_constant
                )
            );

        const __m512i ss2 =
            _mm512_xor_si512(
                ss1,
                rotated_a
            );

        __m512i ff;
        __m512i gg;

        if (round <= 15U) {
            ff =
                _mm512_xor_si512(
                    _mm512_xor_si512(
                        a,
                        b
                    ),
                    c
                );

            gg =
                _mm512_xor_si512(
                    _mm512_xor_si512(
                        e,
                        f
                    ),
                    g
                );
        } else {
            ff =
                _mm512_or_si512(
                    _mm512_or_si512(
                        _mm512_and_si512(a, b),
                        _mm512_and_si512(a, c)
                    ),
                    _mm512_and_si512(b, c)
                );

            gg =
                _mm512_or_si512(
                    _mm512_and_si512(e, f),
                    _mm512_andnot_si512(e, g)
                );
        }

        const __m512i derived_word =
            _mm512_xor_si512(
                words[round],
                words[round + 4U]
            );

        const __m512i tt1 =
            _mm512_add_epi32(
                _mm512_add_epi32(
                    _mm512_add_epi32(
                        ff,
                        d
                    ),
                    ss2
                ),
                derived_word
            );

        const __m512i tt2 =
            _mm512_add_epi32(
                _mm512_add_epi32(
                    _mm512_add_epi32(
                        gg,
                        h
                    ),
                    ss1
                ),
                words[round]
            );

        d = c;
        c = rotate_left_9(b);
        b = a;
        a = tt1;

        h = g;
        g = rotate_left_19(f);
        f = e;
        e = permutation_p0(tt2);
    }

    state[0] = _mm512_xor_si512(state[0], a);
    state[1] = _mm512_xor_si512(state[1], b);
    state[2] = _mm512_xor_si512(state[2], c);
    state[3] = _mm512_xor_si512(state[3], d);
    state[4] = _mm512_xor_si512(state[4], e);
    state[5] = _mm512_xor_si512(state[5], f);
    state[6] = _mm512_xor_si512(state[6], g);
    state[7] = _mm512_xor_si512(state[7], h);
}

int sm3_hash_x16_avx512(
    const uint8_t *messages[16],
    size_t length,
    uint8_t digests[16][SM3_DIGEST_SIZE]
)
{
    if (messages == NULL ||
        digests == NULL) {
        return -1;
    }

    if (length >
        (size_t)(UINT64_MAX / UINT64_C(8))) {
        return -1;
    }

    for (size_t lane = 0U;
         lane < 16U;
         ++lane) {
        if (length != 0U &&
            messages[lane] == NULL) {
            return -1;
        }
    }

    __m512i state[8];

    state[0] = _mm512_set1_epi32((int)UINT32_C(0x7380166f));
    state[1] = _mm512_set1_epi32((int)UINT32_C(0x4914b2b9));
    state[2] = _mm512_set1_epi32((int)UINT32_C(0x172442d7));
    state[3] = _mm512_set1_epi32((int)UINT32_C(0xda8a0600));
    state[4] = _mm512_set1_epi32((int)UINT32_C(0xa96f30bc));
    state[5] = _mm512_set1_epi32((int)UINT32_C(0x163138aa));
    state[6] = _mm512_set1_epi32((int)UINT32_C(0xe38dee4d));
    state[7] = _mm512_set1_epi32((int)UINT32_C(0xb0fb0e4e));

    const size_t complete_blocks =
        length / SM3_BLOCK_SIZE;

    const size_t remainder =
        length % SM3_BLOCK_SIZE;

    for (size_t block_index = 0U;
         block_index < complete_blocks;
         ++block_index) {
        const uint8_t *block_pointers[16];

        for (size_t lane = 0U;
             lane < 16U;
             ++lane) {
            block_pointers[lane] =
                &messages[lane][
                    block_index *
                    SM3_BLOCK_SIZE
                ];
        }

        sm3_compress_x16_avx512(
            state,
            block_pointers
        );
    }

    /*
     * SM3 填充最多占两个分组。
     */
    uint8_t padding[16][SM3_BLOCK_SIZE * 2U];

    memset(
        padding,
        0,
        sizeof(padding)
    );

    const uint64_t bit_length =
        (uint64_t)length *
        UINT64_C(8);

    const size_t padding_block_count =
        remainder <= 55U
            ? 1U
            : 2U;

    for (size_t lane = 0U;
         lane < 16U;
         ++lane) {
        if (remainder != 0U) {
            memcpy(
                padding[lane],
                &messages[lane][
                    complete_blocks *
                    SM3_BLOCK_SIZE
                ],
                remainder
            );
        }

        padding[lane][remainder] = 0x80U;

        if (padding_block_count == 1U) {
            store_be64(
                &padding[lane][56],
                bit_length
            );
        } else {
            store_be64(
                &padding[lane][120],
                bit_length
            );
        }
    }

    for (size_t padding_block = 0U;
         padding_block < padding_block_count;
         ++padding_block) {
        const uint8_t *block_pointers[16];

        for (size_t lane = 0U;
             lane < 16U;
             ++lane) {
            block_pointers[lane] =
                &padding[lane][
                    padding_block *
                    SM3_BLOCK_SIZE
                ];
        }

        sm3_compress_x16_avx512(
            state,
            block_pointers
        );
    }

    /*
     * 将 16 个 SIMD lane 分离成 8 个摘要。
     */
    for (size_t state_word = 0U;
         state_word < 8U;
         ++state_word) {
        uint32_t lanes[16];

        _mm512_storeu_si512(
            (void *)lanes,
            state[state_word]
        );

        for (size_t lane = 0U;
             lane < 16U;
             ++lane) {
            store_be32(
                &digests[lane][
                    state_word * 4U
                ],
                lanes[lane]
            );
        }
    }

    _mm256_zeroupper();

    return 0;
}
