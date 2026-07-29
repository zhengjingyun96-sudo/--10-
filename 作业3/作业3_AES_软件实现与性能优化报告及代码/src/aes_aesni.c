#include "aes.h"

#include <stddef.h>
#include <stdint.h>
#include <wmmintrin.h>

/*
 * 执行 AES-128 的一次密钥扩展。
 *
 * rcon_value 必须是编译期立即数，因此使用宏，
 * 不能改成普通函数参数。
 */
#define AES128_EXPAND_STEP(current_key, rcon_value)       \
    do {                                                  \
        __m128i assist = _mm_aeskeygenassist_si128(       \
            (current_key),                                \
            (rcon_value)                                  \
        );                                                \
                                                        \
        assist = _mm_shuffle_epi32(assist, 0xff);         \
                                                        \
        __m128i shifted =                                 \
            _mm_slli_si128((current_key), 4);             \
                                                        \
        (current_key) = _mm_xor_si128(                    \
            (current_key),                                \
            shifted                                      \
        );                                                \
                                                        \
        shifted = _mm_slli_si128(shifted, 4);             \
                                                        \
        (current_key) = _mm_xor_si128(                    \
            (current_key),                                \
            shifted                                      \
        );                                                \
                                                        \
        shifted = _mm_slli_si128(shifted, 4);             \
                                                        \
        (current_key) = _mm_xor_si128(                    \
            (current_key),                                \
            shifted                                      \
        );                                                \
                                                        \
        (current_key) = _mm_xor_si128(                    \
            (current_key),                                \
            assist                                       \
        );                                                \
    } while (0)

static __m128i load_round_key(
    const uint8_t round_key[16]
)
{
    return _mm_loadu_si128(
        (const __m128i *)(const void *)round_key
    );
}

static void store_round_key(
    uint8_t round_key[16],
    __m128i value
)
{
    _mm_storeu_si128(
        (__m128i *)(void *)round_key,
        value
    );
}

/*
 * 使用 AESKEYGENASSIST 生成 11 组加密轮密钥。
 *
 * 解密中间轮密钥使用 AESIMC 转换：
 *
 * dec[0]  = enc[10]
 * dec[1]  = AESIMC(enc[9])
 * ...
 * dec[9]  = AESIMC(enc[1])
 * dec[10] = enc[0]
 */
int aes128_aesni_setkey(
    aes128_aesni_ctx *ctx,
    const uint8_t key[16]
)
{
    if (ctx == NULL || key == NULL) {
        return -1;
    }

    __m128i encryption_keys[
        AES128_ROUNDS + 1
    ];

    __m128i current_key =
        _mm_loadu_si128(
            (const __m128i *)(const void *)key
        );

    encryption_keys[0] = current_key;

    AES128_EXPAND_STEP(current_key, 0x01);
    encryption_keys[1] = current_key;

    AES128_EXPAND_STEP(current_key, 0x02);
    encryption_keys[2] = current_key;

    AES128_EXPAND_STEP(current_key, 0x04);
    encryption_keys[3] = current_key;

    AES128_EXPAND_STEP(current_key, 0x08);
    encryption_keys[4] = current_key;

    AES128_EXPAND_STEP(current_key, 0x10);
    encryption_keys[5] = current_key;

    AES128_EXPAND_STEP(current_key, 0x20);
    encryption_keys[6] = current_key;

    AES128_EXPAND_STEP(current_key, 0x40);
    encryption_keys[7] = current_key;

    AES128_EXPAND_STEP(current_key, 0x80);
    encryption_keys[8] = current_key;

    AES128_EXPAND_STEP(current_key, 0x1b);
    encryption_keys[9] = current_key;

    AES128_EXPAND_STEP(current_key, 0x36);
    encryption_keys[10] = current_key;

    for (unsigned round = 0;
         round <= AES128_ROUNDS;
         ++round) {
        store_round_key(
            ctx->encryption_round_keys[round],
            encryption_keys[round]
        );
    }

    /*
     * 解密第一组轮密钥使用加密最后一组轮密钥。
     */
    store_round_key(
        ctx->decryption_round_keys[0],
        encryption_keys[AES128_ROUNDS]
    );

    /*
     * 解密中间轮密钥必须先执行 InvMixColumns。
     */
    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        const __m128i transformed =
            _mm_aesimc_si128(
                encryption_keys[
                    AES128_ROUNDS - round
                ]
            );

        store_round_key(
            ctx->decryption_round_keys[round],
            transformed
        );
    }

    store_round_key(
        ctx->decryption_round_keys[AES128_ROUNDS],
        encryption_keys[0]
    );

    return 0;
}

/*
 * 单分组 AES-NI 加密。
 */
void aes128_aesni_encrypt_block(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    __m128i state =
        _mm_loadu_si128(
            (const __m128i *)(const void *)input
        );

    state = _mm_xor_si128(
        state,
        load_round_key(
            ctx->encryption_round_keys[0]
        )
    );

    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        state = _mm_aesenc_si128(
            state,
            load_round_key(
                ctx->encryption_round_keys[round]
            )
        );
    }

    state = _mm_aesenclast_si128(
        state,
        load_round_key(
            ctx->encryption_round_keys[
                AES128_ROUNDS
            ]
        )
    );

    _mm_storeu_si128(
        (__m128i *)(void *)output,
        state
    );
}

/*
 * 单分组 AES-NI 解密。
 */
void aes128_aesni_decrypt_block(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    __m128i state =
        _mm_loadu_si128(
            (const __m128i *)(const void *)input
        );

    state = _mm_xor_si128(
        state,
        load_round_key(
            ctx->decryption_round_keys[0]
        )
    );

    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        state = _mm_aesdec_si128(
            state,
            load_round_key(
                ctx->decryption_round_keys[round]
            )
        );
    }

    state = _mm_aesdeclast_si128(
        state,
        load_round_key(
            ctx->decryption_round_keys[
                AES128_ROUNDS
            ]
        )
    );

    _mm_storeu_si128(
        (__m128i *)(void *)output,
        state
    );
}

/*
 * 同时处理 4 个相互独立的 AES 分组。
 *
 * 四个状态之间不存在数据依赖，
 * CPU 可以交错执行四条 AESENC 依赖链。
 */
void aes128_aesni_encrypt4(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[64],
    uint8_t output[64]
)
{
    __m128i state0 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[0]
        );

    __m128i state1 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[16]
        );

    __m128i state2 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[32]
        );

    __m128i state3 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[48]
        );

    __m128i round_key =
        load_round_key(
            ctx->encryption_round_keys[0]
        );

    state0 = _mm_xor_si128(state0, round_key);
    state1 = _mm_xor_si128(state1, round_key);
    state2 = _mm_xor_si128(state2, round_key);
    state3 = _mm_xor_si128(state3, round_key);

    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        round_key = load_round_key(
            ctx->encryption_round_keys[round]
        );

        state0 = _mm_aesenc_si128(
            state0,
            round_key
        );

        state1 = _mm_aesenc_si128(
            state1,
            round_key
        );

        state2 = _mm_aesenc_si128(
            state2,
            round_key
        );

        state3 = _mm_aesenc_si128(
            state3,
            round_key
        );
    }

    round_key = load_round_key(
        ctx->encryption_round_keys[
            AES128_ROUNDS
        ]
    );

    state0 = _mm_aesenclast_si128(
        state0,
        round_key
    );

    state1 = _mm_aesenclast_si128(
        state1,
        round_key
    );

    state2 = _mm_aesenclast_si128(
        state2,
        round_key
    );

    state3 = _mm_aesenclast_si128(
        state3,
        round_key
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[0],
        state0
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[16],
        state1
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[32],
        state2
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[48],
        state3
    );
}

/*
 * 同时处理 8 个相互独立的 AES 分组。
 */
void aes128_aesni_encrypt8(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[128],
    uint8_t output[128]
)
{
    __m128i state0 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[0]
        );

    __m128i state1 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[16]
        );

    __m128i state2 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[32]
        );

    __m128i state3 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[48]
        );

    __m128i state4 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[64]
        );

    __m128i state5 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[80]
        );

    __m128i state6 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[96]
        );

    __m128i state7 =
        _mm_loadu_si128(
            (const __m128i *)(const void *)&input[112]
        );

    __m128i round_key =
        load_round_key(
            ctx->encryption_round_keys[0]
        );

    state0 = _mm_xor_si128(state0, round_key);
    state1 = _mm_xor_si128(state1, round_key);
    state2 = _mm_xor_si128(state2, round_key);
    state3 = _mm_xor_si128(state3, round_key);
    state4 = _mm_xor_si128(state4, round_key);
    state5 = _mm_xor_si128(state5, round_key);
    state6 = _mm_xor_si128(state6, round_key);
    state7 = _mm_xor_si128(state7, round_key);

    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        round_key = load_round_key(
            ctx->encryption_round_keys[round]
        );

        state0 = _mm_aesenc_si128(state0, round_key);
        state1 = _mm_aesenc_si128(state1, round_key);
        state2 = _mm_aesenc_si128(state2, round_key);
        state3 = _mm_aesenc_si128(state3, round_key);
        state4 = _mm_aesenc_si128(state4, round_key);
        state5 = _mm_aesenc_si128(state5, round_key);
        state6 = _mm_aesenc_si128(state6, round_key);
        state7 = _mm_aesenc_si128(state7, round_key);
    }

    round_key = load_round_key(
        ctx->encryption_round_keys[
            AES128_ROUNDS
        ]
    );

    state0 = _mm_aesenclast_si128(state0, round_key);
    state1 = _mm_aesenclast_si128(state1, round_key);
    state2 = _mm_aesenclast_si128(state2, round_key);
    state3 = _mm_aesenclast_si128(state3, round_key);
    state4 = _mm_aesenclast_si128(state4, round_key);
    state5 = _mm_aesenclast_si128(state5, round_key);
    state6 = _mm_aesenclast_si128(state6, round_key);
    state7 = _mm_aesenclast_si128(state7, round_key);

    _mm_storeu_si128(
        (__m128i *)(void *)&output[0],
        state0
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[16],
        state1
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[32],
        state2
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[48],
        state3
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[64],
        state4
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[80],
        state5
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[96],
        state6
    );

    _mm_storeu_si128(
        (__m128i *)(void *)&output[112],
        state7
    );
}
