#include "sm3.h"

#include <arm_neon.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SM3_NEON_LANES 4U

static uint32_t rotate_left_scalar(
    uint32_t value,
    unsigned count
)
{
    count &= 31U;

    if (count == 0U) {
        return value;
    }

    return
        (value << count) |
        (value >> (32U - count));
}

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

static uint32x4_t rotate_left_7(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 7),
        vshrq_n_u32(value, 25)
    );
}

static uint32x4_t rotate_left_9(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 9),
        vshrq_n_u32(value, 23)
    );
}

static uint32x4_t rotate_left_12(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 12),
        vshrq_n_u32(value, 20)
    );
}

static uint32x4_t rotate_left_15(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 15),
        vshrq_n_u32(value, 17)
    );
}

static uint32x4_t rotate_left_17(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 17),
        vshrq_n_u32(value, 15)
    );
}

static uint32x4_t rotate_left_19(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 19),
        vshrq_n_u32(value, 13)
    );
}

static uint32x4_t rotate_left_23(
    uint32x4_t value
)
{
    return vorrq_u32(
        vshlq_n_u32(value, 23),
        vshrq_n_u32(value, 9)
    );
}

static uint32x4_t permutation_p0(
    uint32x4_t value
)
{
    return veorq_u32(
        value,
        veorq_u32(
            rotate_left_9(value),
            rotate_left_17(value)
        )
    );
}

static uint32x4_t permutation_p1(
    uint32x4_t value
)
{
    return veorq_u32(
        value,
        veorq_u32(
            rotate_left_15(value),
            rotate_left_23(value)
        )
    );
}

/*
 * 同时压缩四条消息的一个 64 字节分组。
 *
 * state[0] 的四个 lane 分别表示四条消息的 A；
 * state[1] 的四个 lane 分别表示四条消息的 B；
 * 其余状态字同理。
 */
#if defined(__GNUC__)
__attribute__((noinline, noclone))
#endif
static void sm3_compress_x4_neon(
    uint32x4_t state[8],
    const uint8_t *blocks[SM3_NEON_LANES]
)
{
    uint32x4_t words[68];

    /*
     * GPR/标量负责从四个不连续地址读取并执行大端转换；
     * NEON 负责后续四路消息扩展和压缩。
     */
    for (size_t word = 0U;
         word < 16U;
         ++word) {
        uint32_t lanes[SM3_NEON_LANES];

        for (size_t lane = 0U;
             lane < SM3_NEON_LANES;
             ++lane) {
            lanes[lane] =
                load_be32(
                    &blocks[lane][word * 4U]
                );
        }

        words[word] =
            vld1q_u32(lanes);
    }

    for (size_t word = 16U;
         word < 68U;
         ++word) {
        const uint32x4_t temporary =
            veorq_u32(
                veorq_u32(
                    words[word - 16U],
                    words[word - 9U]
                ),
                rotate_left_15(
                    words[word - 3U]
                )
            );

        words[word] =
            veorq_u32(
                veorq_u32(
                    permutation_p1(temporary),
                    rotate_left_7(
                        words[word - 13U]
                    )
                ),
                words[word - 6U]
            );
    }

    uint32x4_t a = state[0];
    uint32x4_t b = state[1];
    uint32x4_t c = state[2];
    uint32x4_t d = state[3];
    uint32x4_t e = state[4];
    uint32x4_t f = state[5];
    uint32x4_t g = state[6];
    uint32x4_t h = state[7];

    for (unsigned round = 0U;
         round < 64U;
         ++round) {
        const uint32_t scalar_constant =
            round <= 15U
                ? UINT32_C(0x79cc4519)
                : UINT32_C(0x7a879d8a);

        /*
         * 常量循环移位在 GPR 中完成后广播到四个 NEON lane，
         * 形成 SIMD 与通用寄存器的混合计算。
         */
        const uint32x4_t round_constant =
            vdupq_n_u32(
                rotate_left_scalar(
                    scalar_constant,
                    round
                )
            );

        const uint32x4_t rotated_a =
            rotate_left_12(a);

        const uint32x4_t ss1 =
            rotate_left_7(
                vaddq_u32(
                    vaddq_u32(
                        rotated_a,
                        e
                    ),
                    round_constant
                )
            );

        const uint32x4_t ss2 =
            veorq_u32(
                ss1,
                rotated_a
            );

        uint32x4_t ff;
        uint32x4_t gg;

        if (round <= 15U) {
            ff =
                veorq_u32(
                    veorq_u32(a, b),
                    c
                );

            gg =
                veorq_u32(
                    veorq_u32(e, f),
                    g
                );
        } else {
            ff =
                vorrq_u32(
                    vorrq_u32(
                        vandq_u32(a, b),
                        vandq_u32(a, c)
                    ),
                    vandq_u32(b, c)
                );

            /*
             * GG = (E & F) | ((~E) & G)
             *
             * vbicq_u32(G, E) 等价于 G & (~E)。
             */
            gg =
                vorrq_u32(
                    vandq_u32(e, f),
                    vbicq_u32(g, e)
                );
        }

        const uint32x4_t derived_word =
            veorq_u32(
                words[round],
                words[round + 4U]
            );

        const uint32x4_t tt1 =
            vaddq_u32(
                vaddq_u32(
                    vaddq_u32(
                        ff,
                        d
                    ),
                    ss2
                ),
                derived_word
            );

        const uint32x4_t tt2 =
            vaddq_u32(
                vaddq_u32(
                    vaddq_u32(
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

    state[0] = veorq_u32(state[0], a);
    state[1] = veorq_u32(state[1], b);
    state[2] = veorq_u32(state[2], c);
    state[3] = veorq_u32(state[3], d);
    state[4] = veorq_u32(state[4], e);
    state[5] = veorq_u32(state[5], f);
    state[6] = veorq_u32(state[6], g);
    state[7] = veorq_u32(state[7], h);
}

int sm3_hash_x4_neon(
    const uint8_t *messages[4],
    size_t length,
    uint8_t digests[4][SM3_DIGEST_SIZE]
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
         lane < SM3_NEON_LANES;
         ++lane) {
        if (length != 0U &&
            messages[lane] == NULL) {
            return -1;
        }
    }

    uint32x4_t state[8];

    state[0] =
        vdupq_n_u32(UINT32_C(0x7380166f));

    state[1] =
        vdupq_n_u32(UINT32_C(0x4914b2b9));

    state[2] =
        vdupq_n_u32(UINT32_C(0x172442d7));

    state[3] =
        vdupq_n_u32(UINT32_C(0xda8a0600));

    state[4] =
        vdupq_n_u32(UINT32_C(0xa96f30bc));

    state[5] =
        vdupq_n_u32(UINT32_C(0x163138aa));

    state[6] =
        vdupq_n_u32(UINT32_C(0xe38dee4d));

    state[7] =
        vdupq_n_u32(UINT32_C(0xb0fb0e4e));

    const size_t complete_blocks =
        length / SM3_BLOCK_SIZE;

    const size_t remainder =
        length % SM3_BLOCK_SIZE;

    for (size_t block_index = 0U;
         block_index < complete_blocks;
         ++block_index) {
        const uint8_t *block_pointers
            [SM3_NEON_LANES];

        for (size_t lane = 0U;
             lane < SM3_NEON_LANES;
             ++lane) {
            block_pointers[lane] =
                &messages[lane][
                    block_index *
                    SM3_BLOCK_SIZE
                ];
        }

        sm3_compress_x4_neon(
            state,
            block_pointers
        );
    }

    uint8_t padding
        [SM3_NEON_LANES]
        [SM3_BLOCK_SIZE * 2U];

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
         lane < SM3_NEON_LANES;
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

        padding[lane][remainder] =
            UINT8_C(0x80);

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
        const uint8_t *block_pointers
            [SM3_NEON_LANES];

        for (size_t lane = 0U;
             lane < SM3_NEON_LANES;
             ++lane) {
            block_pointers[lane] =
                &padding[lane][
                    padding_block *
                    SM3_BLOCK_SIZE
                ];
        }

        sm3_compress_x4_neon(
            state,
            block_pointers
        );
    }

    for (size_t state_word = 0U;
         state_word < 8U;
         ++state_word) {
        uint32_t lanes[SM3_NEON_LANES];

        vst1q_u32(
            lanes,
            state[state_word]
        );

        for (size_t lane = 0U;
             lane < SM3_NEON_LANES;
             ++lane) {
            store_be32(
                &digests[lane][
                    state_word * 4U
                ],
                lanes[lane]
            );
        }
    }

    return 0;
}
