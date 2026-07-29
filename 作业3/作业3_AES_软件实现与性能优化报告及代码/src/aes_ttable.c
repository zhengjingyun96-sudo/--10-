#include "aes.h"

#include <stddef.h>
#include <stdint.h>

/*
 * AES S-box。
 *
 * T-table 初始化和最后一轮仍需要使用 S-box。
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
 * 四张 AES 加密 T-table。
 *
 * 每张表：
 * 256 项 × 4 字节 = 1024 字节。
 *
 * 四张表总计约 4 KiB。
 */
static uint32_t te0[256];
static uint32_t te1[256];
static uint32_t te2[256];
static uint32_t te3[256];

static int tables_initialized = 0;

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)(
        (uint8_t)(x << 1) ^
        ((x & 0x80U) != 0U ? 0x1bU : 0x00U)
    );
}

static uint32_t load_be32(const uint8_t input[4])
{
    return ((uint32_t)input[0] << 24) |
           ((uint32_t)input[1] << 16) |
           ((uint32_t)input[2] << 8)  |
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

static uint32_t rot_word(uint32_t word)
{
    return (word << 8) | (word >> 24);
}

static uint32_t sub_word(uint32_t word)
{
    return ((uint32_t)sbox[(word >> 24) & 0xffU] << 24) |
           ((uint32_t)sbox[(word >> 16) & 0xffU] << 16) |
           ((uint32_t)sbox[(word >> 8)  & 0xffU] << 8)  |
           ((uint32_t)sbox[word & 0xffU]);
}

/*
 * 生成四张加密表。
 *
 * Te0[0] 应等于：
 * 0xc66363a5
 *
 * 这是检查表生成是否正确的重要特征值。
 */
static void initialize_tables(void)
{
    if (tables_initialized != 0) {
        return;
    }

    for (unsigned i = 0; i < 256; ++i) {
        const uint8_t s = sbox[i];
        const uint8_t s2 = xtime(s);
        const uint8_t s3 = (uint8_t)(s2 ^ s);

        te0[i] =
            ((uint32_t)s2 << 24) |
            ((uint32_t)s  << 16) |
            ((uint32_t)s  << 8)  |
            (uint32_t)s3;

        te1[i] =
            ((uint32_t)s3 << 24) |
            ((uint32_t)s2 << 16) |
            ((uint32_t)s  << 8)  |
            (uint32_t)s;

        te2[i] =
            ((uint32_t)s  << 24) |
            ((uint32_t)s3 << 16) |
            ((uint32_t)s2 << 8)  |
            (uint32_t)s;

        te3[i] =
            ((uint32_t)s  << 24) |
            ((uint32_t)s  << 16) |
            ((uint32_t)s3 << 8)  |
            (uint32_t)s2;
    }

    tables_initialized = 1;
}

/*
 * AES-128 密钥扩展。
 *
 * 采用 32 位大端字表示：
 * 4 个初始密钥字 + 40 个扩展字 = 44 个字。
 */
int aes128_ttable_setkey(
    aes128_ttable_ctx *ctx,
    const uint8_t key[16]
)
{
    if (ctx == NULL || key == NULL) {
        return -1;
    }

    initialize_tables();

    for (size_t i = 0; i < 4; ++i) {
        ctx->round_keys[i] =
            load_be32(&key[4 * i]);
    }

    for (size_t i = 4; i < 44; ++i) {
        uint32_t temp = ctx->round_keys[i - 1];

        if ((i % 4U) == 0U) {
            temp =
                sub_word(rot_word(temp)) ^
                ((uint32_t)rcon[(i / 4U) - 1U] << 24);
        }

        ctx->round_keys[i] =
            ctx->round_keys[i - 4] ^ temp;
    }

    return 0;
}

/*
 * AES-128 T-table 单分组加密。
 *
 * 第 1～9 轮使用 T-table。
 * 第 10 轮没有 MixColumns，因此单独使用 S-box。
 */
void aes128_ttable_encrypt_block(
    const aes128_ttable_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
)
{
    uint32_t s0;
    uint32_t s1;
    uint32_t s2;
    uint32_t s3;

    uint32_t t0;
    uint32_t t1;
    uint32_t t2;
    uint32_t t3;

    s0 = load_be32(&input[0])  ^ ctx->round_keys[0];
    s1 = load_be32(&input[4])  ^ ctx->round_keys[1];
    s2 = load_be32(&input[8])  ^ ctx->round_keys[2];
    s3 = load_be32(&input[12]) ^ ctx->round_keys[3];

    for (unsigned round = 1;
         round < AES128_ROUNDS;
         ++round) {
        const uint32_t *rk =
            &ctx->round_keys[4U * round];

        t0 =
            te0[(s0 >> 24) & 0xffU] ^
            te1[(s1 >> 16) & 0xffU] ^
            te2[(s2 >> 8)  & 0xffU] ^
            te3[s3 & 0xffU] ^
            rk[0];

        t1 =
            te0[(s1 >> 24) & 0xffU] ^
            te1[(s2 >> 16) & 0xffU] ^
            te2[(s3 >> 8)  & 0xffU] ^
            te3[s0 & 0xffU] ^
            rk[1];

        t2 =
            te0[(s2 >> 24) & 0xffU] ^
            te1[(s3 >> 16) & 0xffU] ^
            te2[(s0 >> 8)  & 0xffU] ^
            te3[s1 & 0xffU] ^
            rk[2];

        t3 =
            te0[(s3 >> 24) & 0xffU] ^
            te1[(s0 >> 16) & 0xffU] ^
            te2[(s1 >> 8)  & 0xffU] ^
            te3[s2 & 0xffU] ^
            rk[3];

        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
    }

    /*
     * 最后一轮：
     *
     * SubBytes + ShiftRows + AddRoundKey
     *
     * 不执行 MixColumns。
     */
    t0 =
        ((uint32_t)sbox[(s0 >> 24) & 0xffU] << 24) ^
        ((uint32_t)sbox[(s1 >> 16) & 0xffU] << 16) ^
        ((uint32_t)sbox[(s2 >> 8)  & 0xffU] << 8)  ^
        ((uint32_t)sbox[s3 & 0xffU]) ^
        ctx->round_keys[40];

    t1 =
        ((uint32_t)sbox[(s1 >> 24) & 0xffU] << 24) ^
        ((uint32_t)sbox[(s2 >> 16) & 0xffU] << 16) ^
        ((uint32_t)sbox[(s3 >> 8)  & 0xffU] << 8)  ^
        ((uint32_t)sbox[s0 & 0xffU]) ^
        ctx->round_keys[41];

    t2 =
        ((uint32_t)sbox[(s2 >> 24) & 0xffU] << 24) ^
        ((uint32_t)sbox[(s3 >> 16) & 0xffU] << 16) ^
        ((uint32_t)sbox[(s0 >> 8)  & 0xffU] << 8)  ^
        ((uint32_t)sbox[s1 & 0xffU]) ^
        ctx->round_keys[42];

    t3 =
        ((uint32_t)sbox[(s3 >> 24) & 0xffU] << 24) ^
        ((uint32_t)sbox[(s0 >> 16) & 0xffU] << 16) ^
        ((uint32_t)sbox[(s1 >> 8)  & 0xffU] << 8)  ^
        ((uint32_t)sbox[s2 & 0xffU]) ^
        ctx->round_keys[43];

    store_be32(&output[0],  t0);
    store_be32(&output[4],  t1);
    store_be32(&output[8],  t2);
    store_be32(&output[12], t3);
}
