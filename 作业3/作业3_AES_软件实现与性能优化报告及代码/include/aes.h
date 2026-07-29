#ifndef AES_H
#define AES_H

#include <stdint.h>

#define AES128_BLOCK_SIZE 16
#define AES128_ROUNDS 10
#define AES128_EXPANDED_KEY_SIZE 176

/*
 * AES-128:
 * 原始密钥 16 字节；
 * 共 11 组轮密钥；
 * 每组轮密钥 16 字节；
 * 总长度 11 × 16 = 176 字节。
 */
typedef struct {
    uint8_t round_keys[AES128_EXPANDED_KEY_SIZE];
} aes128_ref_ctx;

/* AES-128 密钥扩展 */
int aes128_ref_setkey(
    aes128_ref_ctx *ctx,
    const uint8_t key[16]
);

/* 单个 16 字节分组加密 */
void aes128_ref_encrypt_block(
    const aes128_ref_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);

/* 单个 16 字节分组解密 */
void aes128_ref_decrypt_block(
    const aes128_ref_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);


/*
 * AES-128 T-table 优化版本。
 *
 * 44 个 32 位字分别对应：
 * 11 组轮密钥 × 每组 4 个 32 位字。
 */
typedef struct {
    uint32_t round_keys[44];
} aes128_ttable_ctx;

/* T-table 版本密钥扩展 */
int aes128_ttable_setkey(
    aes128_ttable_ctx *ctx,
    const uint8_t key[16]
);

/* T-table 版本单分组加密 */
void aes128_ttable_encrypt_block(
    const aes128_ttable_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);


/*
 * AES-128 Shuffle/SSSE3 优化版本。
 *
 * 轮密钥仍然以 176 字节形式保存：
 * 11 组轮密钥 × 16 字节。
 */
typedef struct {
    uint8_t round_keys[AES128_EXPANDED_KEY_SIZE];
} aes128_shuffle_ctx;

/* Shuffle 版本密钥扩展 */
int aes128_shuffle_setkey(
    aes128_shuffle_ctx *ctx,
    const uint8_t key[16]
);

/* Shuffle 版本单分组加密 */
void aes128_shuffle_encrypt_block(
    const aes128_shuffle_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);


/*
 * AES-128 AES-NI 上下文。
 *
 * encryption_round_keys:
 *   AESENC/AESENCLAST 使用的 11 组轮密钥。
 *
 * decryption_round_keys:
 *   AESDEC/AESDECLAST 使用的 11 组轮密钥。
 */
typedef struct {
    _Alignas(16)
    uint8_t encryption_round_keys
        [AES128_ROUNDS + 1][AES128_BLOCK_SIZE];

    _Alignas(16)
    uint8_t decryption_round_keys
        [AES128_ROUNDS + 1][AES128_BLOCK_SIZE];
} aes128_aesni_ctx;

/* 使用 AESKEYGENASSIST 扩展 AES-128 密钥。 */
int aes128_aesni_setkey(
    aes128_aesni_ctx *ctx,
    const uint8_t key[16]
);

/* AES-NI 单分组加密。 */
void aes128_aesni_encrypt_block(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);

/* AES-NI 单分组解密。 */
void aes128_aesni_decrypt_block(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[16],
    uint8_t output[16]
);

/* 同时加密 4 个独立分组，共 64 字节。 */
void aes128_aesni_encrypt4(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[64],
    uint8_t output[64]
);

/* 同时加密 8 个独立分组，共 128 字节。 */
void aes128_aesni_encrypt8(
    const aes128_aesni_ctx *ctx,
    const uint8_t input[128],
    uint8_t output[128]
);

#endif
