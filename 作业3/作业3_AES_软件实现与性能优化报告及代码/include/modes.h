#ifndef MODES_H
#define MODES_H

#include "aes.h"

#include <stddef.h>
#include <stdint.h>

/*
 * AES-CTR 基础实现。
 *
 * initial_counter 是 16 字节大端计数器。
 * 加密和解密调用同一个函数。
 */
int aes128_ctr_ref_crypt(
    const aes128_ref_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

int aes128_ctr_ttable_crypt(
    const aes128_ttable_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

int aes128_ctr_aesni_1way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

int aes128_ctr_aesni_4way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);

int aes128_ctr_aesni_8way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
);


/*
 * AES-128-GCM 基础版本。
 *
 * 当前阶段：
 * - 仅支持标准的 96-bit IV；
 * - AES 部分使用 AES-NI；
 * - GHASH 使用基础位运算实现；
 * - 认证标签长度固定为 16 字节。
 *
 * 返回值：
 *  0  成功；
 * -1  参数错误；
 * -2  认证标签校验失败。
 */
int aes128_gcm_ref_encrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t plaintext_length,
    uint8_t tag[16]
);

int aes128_gcm_ref_decrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t ciphertext_length,
    const uint8_t tag[16]
);


/*
 * AES-128-GCM PCLMULQDQ 优化版本。
 *
 * 当前版本：
 * - 仅支持 96-bit IV；
 * - AES 使用 AES-NI；
 * - GHASH 使用 PCLMULQDQ；
 * - 标签固定为 16 字节。
 */
int aes128_gcm_pclmul_encrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t plaintext_length,
    uint8_t tag[16]
);

int aes128_gcm_pclmul_decrypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t iv[12],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t ciphertext_length,
    const uint8_t tag[16]
);


/*
 * GHASH PCLMUL 乘法诊断接口。
 *
 * 仅用于测试 PCLMUL 乘法与基础逐位乘法是否一致。
 */
void aes128_ghash_pclmul_multiply_test(
    const uint8_t x[16],
    const uint8_t h[16],
    uint8_t output[16]
);


/*
 * AES-128-XTS 使用两个独立的 AES-128 密钥：
 *
 * combined_key[0..15]  ：数据密钥 K1；
 * combined_key[16..31] ：tweak 密钥 K2。
 */
typedef struct {
    aes128_ref_ctx data_ctx;
    aes128_ref_ctx tweak_ctx;
} aes128_xts_ref_ctx;

typedef struct {
    aes128_aesni_ctx data_ctx;
    aes128_aesni_ctx tweak_ctx;
} aes128_xts_aesni_ctx;

int aes128_xts_ref_setkey(
    aes128_xts_ref_ctx *ctx,
    const uint8_t combined_key[32]
);

int aes128_xts_aesni_setkey(
    aes128_xts_aesni_ctx *ctx,
    const uint8_t combined_key[32]
);

/*
 * data_unit_tweak 是经过调用者编码的 16 字节数据单元标识。
 *
 * 当前接口完整支持：
 * - 整分组数据；
 * - 非整分组数据；
 * - XTS ciphertext stealing；
 * - 原地加密和解密。
 *
 * XTS 数据长度必须不少于 16 字节。
 */
int aes128_xts_ref_encrypt(
    const aes128_xts_ref_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t length
);

int aes128_xts_ref_decrypt(
    const aes128_xts_ref_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t length
);

int aes128_xts_aesni_encrypt(
    const aes128_xts_aesni_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *plaintext,
    uint8_t *ciphertext,
    size_t length
);

int aes128_xts_aesni_decrypt(
    const aes128_xts_aesni_ctx *ctx,
    const uint8_t data_unit_tweak[16],
    const uint8_t *ciphertext,
    uint8_t *plaintext,
    size_t length
);

#endif
