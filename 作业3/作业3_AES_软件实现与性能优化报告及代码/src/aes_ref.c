#include "aes.h"

#include <stddef.h>
#include <string.h>

/*
 * AES 正向 S-box。
 *
 * 当前版本是基础软件实现，因此直接使用 256 字节查找表。
 * 这与后面的 T-table 优化不同：
 * 这里的 S-box 仅完成 SubBytes。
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

/* AES 逆向 S-box，用于解密的 InvSubBytes。 */
static const uint8_t inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,
    0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,
    0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,
    0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,
    0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,
    0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,
    0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,
    0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,
    0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,
    0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,
    0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,
    0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,
    0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,
    0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,
    0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,
    0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,
    0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

/* AES-128 密钥扩展所需的轮常数。 */
static const uint8_t rcon[10] = {
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1b, 0x36
};

/*
 * GF(2^8) 中乘以 x，也就是乘以 0x02。
 *
 * AES 使用的不可约多项式：
 * x^8 + x^4 + x^3 + x + 1
 *
 * 对应低 8 位常量为 0x1b。
 */
static uint8_t xtime(uint8_t x)
{
    return (uint8_t)(
        (uint8_t)(x << 1) ^
        ((x & 0x80U) != 0U ? 0x1bU : 0x00U)
    );
}

/*
 * GF(2^8) 通用乘法。
 *
 * 该函数主要用于逆 MixColumns。
 * 基础实现优先保证正确性，不追求性能。
 */
static uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t result = 0;

    for (unsigned i = 0; i < 8; ++i) {
        if ((b & 1U) != 0U) {
            result ^= a;
        }

        a = xtime(a);
        b >>= 1;
    }

    return result;
}

/*
 * AddRoundKey：
 * 当前状态与 16 字节轮密钥逐字节异或。
 */
static void add_round_key(
    uint8_t state[16],
    const uint8_t round_key[16]
)
{
    for (size_t i = 0; i < 16; ++i) {
        state[i] ^= round_key[i];
    }
}

/*
 * SubBytes：
 * 对状态中的每个字节执行 S-box 替换。
 */
static void sub_bytes(uint8_t state[16])
{
    for (size_t i = 0; i < 16; ++i) {
        state[i] = sbox[state[i]];
    }
}

/* 解密使用的 InvSubBytes。 */
static void inv_sub_bytes(uint8_t state[16])
{
    for (size_t i = 0; i < 16; ++i) {
        state[i] = inv_sbox[state[i]];
    }
}

/*
 * 本实现采用 AES 标准的列优先状态布局：
 *
 * state[0]   state[4]   state[8]   state[12]
 * state[1]   state[5]   state[9]   state[13]
 * state[2]   state[6]   state[10]  state[14]
 * state[3]   state[7]   state[11]  state[15]
 *
 * ShiftRows：
 * 第 0 行左移 0；
 * 第 1 行左移 1；
 * 第 2 行左移 2；
 * 第 3 行左移 3。
 */
static void shift_rows(uint8_t state[16])
{
    uint8_t tmp[16];

    tmp[0]  = state[0];
    tmp[1]  = state[5];
    tmp[2]  = state[10];
    tmp[3]  = state[15];

    tmp[4]  = state[4];
    tmp[5]  = state[9];
    tmp[6]  = state[14];
    tmp[7]  = state[3];

    tmp[8]  = state[8];
    tmp[9]  = state[13];
    tmp[10] = state[2];
    tmp[11] = state[7];

    tmp[12] = state[12];
    tmp[13] = state[1];
    tmp[14] = state[6];
    tmp[15] = state[11];

    memcpy(state, tmp, 16);
}

/* ShiftRows 的逆变换。 */
static void inv_shift_rows(uint8_t state[16])
{
    uint8_t tmp[16];

    tmp[0]  = state[0];
    tmp[1]  = state[13];
    tmp[2]  = state[10];
    tmp[3]  = state[7];

    tmp[4]  = state[4];
    tmp[5]  = state[1];
    tmp[6]  = state[14];
    tmp[7]  = state[11];

    tmp[8]  = state[8];
    tmp[9]  = state[5];
    tmp[10] = state[2];
    tmp[11] = state[15];

    tmp[12] = state[12];
    tmp[13] = state[9];
    tmp[14] = state[6];
    tmp[15] = state[3];

    memcpy(state, tmp, 16);
}

/*
 * MixColumns：
 *
 * 每一列乘以下列矩阵：
 *
 * [02 03 01 01]
 * [01 02 03 01]
 * [01 01 02 03]
 * [03 01 01 02]
 */
static void mix_columns(uint8_t state[16])
{
    for (size_t column = 0; column < 4; ++column) {
        const size_t i = 4 * column;

        const uint8_t a0 = state[i];
        const uint8_t a1 = state[i + 1];
        const uint8_t a2 = state[i + 2];
        const uint8_t a3 = state[i + 3];

        state[i] = (uint8_t)(
            xtime(a0) ^
            (xtime(a1) ^ a1) ^
            a2 ^
            a3
        );

        state[i + 1] = (uint8_t)(
            a0 ^
            xtime(a1) ^
            (xtime(a2) ^ a2) ^
            a3
        );

        state[i + 2] = (uint8_t)(
            a0 ^
            a1 ^
            xtime(a2) ^
            (xtime(a3) ^ a3)
        );

        state[i + 3] = (uint8_t)(
            (xtime(a0) ^ a0) ^
            a1 ^
            a2 ^
            xtime(a3)
        );
    }
}

/*
 * InvMixColumns：
 *
 * 每一列乘以下列矩阵：
 *
 * [0e 0b 0d 09]
 * [09 0e 0b 0d]
 * [0d 09 0e 0b]
 * [0b 0d 09 0e]
 */
static void inv_mix_columns(uint8_t state[16])
{
    for (size_t column = 0; column < 4; ++column) {
        const size_t i = 4 * column;

        const uint8_t a0 = state[i];
        const uint8_t a1 = state[i + 1];
        const uint8_t a2 = state[i + 2];
        const uint8_t a3 = state[i + 3];

        state[i] = (uint8_t)(
            gf_mul(a0, 0x0e) ^
            gf_mul(a1, 0x0b) ^
            gf_mul(a2, 0x0d) ^
            gf_mul(a3, 0x09)
        );

        state[i + 1] = (uint8_t)(
            gf_mul(a0, 0x09) ^
            gf_mul(a1, 0x0e) ^
            gf_mul(a2, 0x0b) ^
            gf_mul(a3, 0x0d)
        );

        state[i + 2] = (uint8_t)(
            gf_mul(a0, 0x0d) ^
            gf_mul(a1, 0x09) ^
            gf_mul(a2, 0x0e) ^
            gf_mul(a3, 0x0b)
        );

        state[i + 3] = (uint8_t)(
            gf_mul(a0, 0x0b) ^
            gf_mul(a1, 0x0d) ^
            gf_mul(a2, 0x09) ^
            gf_mul(a3, 0x0e)
        );
    }
}

/*
 * AES-128 密钥扩展。
 *
 * 输入：16 字节原始密钥。
 * 输出：176 字节轮密钥。
 *
 * 每 16 字节产生一组新的轮密钥。
 */
int aes128_ref_setkey(
    aes128_ref_ctx *ctx,
    const uint8_t key[16]
)
{
    if (ctx == NULL || key == NULL) {
        return -1;
    }

    memcpy(ctx->round_keys, key, 16);

    size_t generated = 16;
    unsigned rcon_index = 0;
    uint8_t temp[4];

    while (generated < AES128_EXPANDED_KEY_SIZE) {
        /*
         * 取当前已生成密钥的最后 4 字节。
         */
        memcpy(
            temp,
            &ctx->round_keys[generated - 4],
            sizeof(temp)
        );

        /*
         * 每生成一组新轮密钥时执行：
         *
         * RotWord
         * SubWord
         * XOR Rcon
         */
        if ((generated % 16U) == 0U) {
            const uint8_t first = temp[0];

            /* RotWord + SubWord */
            temp[0] = sbox[temp[1]];
            temp[1] = sbox[temp[2]];
            temp[2] = sbox[temp[3]];
            temp[3] = sbox[first];

            /* XOR Rcon */
            temp[0] ^= rcon[rcon_index];
            ++rcon_index;
        }

        /*
         * 新字节 = 前 16 字节对应位置 XOR temp。
         */
        for (size_t i = 0; i < 4; ++i) {
            ctx->round_keys[generated] = (uint8_t)(
                ctx->round_keys[generated - 16] ^
                temp[i]
            );

            ++generated;
        }
    }

    return 0;
}

/*
 * AES-128 单分组加密。
 *
 * 流程：
 *
 * 初始 AddRoundKey
 *
 * 第 1～9 轮：
 * SubBytes
 * ShiftRows
 * MixColumns
 * AddRoundKey
 *
 * 第 10 轮：
 * SubBytes
 * ShiftRows
 * AddRoundKey
 *
 * 最后一轮不执行 MixColumns。
 */
void aes128_ref_encrypt_block(
    const aes128_ref_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    uint8_t state[16];

    memcpy(state, input, sizeof(state));

    /* 初始轮密钥加 */
    add_round_key(
        state,
        &ctx->round_keys[0]
    );

    /* 第 1～9 轮 */
    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);

        add_round_key(
            state,
            &ctx->round_keys[16U * round]
        );
    }

    /* 第 10 轮，不执行 MixColumns */
    sub_bytes(state);
    shift_rows(state);

    add_round_key(
        state,
        &ctx->round_keys[
            16U * AES128_ROUNDS
        ]
    );

    memcpy(output, state, sizeof(state));
}

/*
 * AES-128 单分组解密。
 *
 * 解密过程按加密逆序执行：
 *
 * 初始使用第 10 轮密钥；
 *
 * 第 9～1 轮：
 * InvShiftRows
 * InvSubBytes
 * AddRoundKey
 * InvMixColumns
 *
 * 最后一轮：
 * InvShiftRows
 * InvSubBytes
 * AddRoundKey
 */
void aes128_ref_decrypt_block(
    const aes128_ref_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    uint8_t state[16];

    memcpy(state, input, sizeof(state));

    /* 首先使用最后一组轮密钥 */
    add_round_key(
        state,
        &ctx->round_keys[
            16U * AES128_ROUNDS
        ]
    );

    /* 第 9～1 轮 */
    for (unsigned round = AES128_ROUNDS - 1;
         round > 0;
         --round) {
        inv_shift_rows(state);
        inv_sub_bytes(state);

        add_round_key(
            state,
            &ctx->round_keys[16U * round]
        );

        inv_mix_columns(state);
    }

    /* 最终逆变换 */
    inv_shift_rows(state);
    inv_sub_bytes(state);

    add_round_key(
        state,
        &ctx->round_keys[0]
    );

    memcpy(output, state, sizeof(state));
}
