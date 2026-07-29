#ifndef SM3_H
#define SM3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SM3_BLOCK_SIZE  64U
#define SM3_DIGEST_SIZE 32U

typedef struct {
    uint32_t state[8];
    uint64_t total_length;
    uint8_t buffer[SM3_BLOCK_SIZE];
    size_t buffer_length;
} sm3_ctx;

int sm3_init(
    sm3_ctx *ctx
);

int sm3_update(
    sm3_ctx *ctx,
    const uint8_t *data,
    size_t length
);

int sm3_final(
    sm3_ctx *ctx,
    uint8_t digest[SM3_DIGEST_SIZE]
);

int sm3_hash(
    const uint8_t *data,
    size_t length,
    uint8_t digest[SM3_DIGEST_SIZE]
);

/*
 * 后续 SIMD 接口。
 *
 * 每个 SIMD 批次中的消息长度相同，
 * 不足完整批次时由调度层回退到标量版本。
 */
int sm3_hash_x8_avx2(
    const uint8_t *messages[8],
    size_t length,
    uint8_t digests[8][SM3_DIGEST_SIZE]
);

int sm3_hash_x16_avx512(
    const uint8_t *messages[16],
    size_t length,
    uint8_t digests[16][SM3_DIGEST_SIZE]
);

int sm3_hash_x4_neon(
    const uint8_t *messages[4],
    size_t length,
    uint8_t digests[4][SM3_DIGEST_SIZE]
);

#ifdef __cplusplus
}
#endif

#endif
