#ifndef SM4_H
#define SM4_H

#include <stdint.h>


#define SM4_BLOCK_SIZE 16
#define SM4_ROUNDS 32


typedef struct {

    uint32_t rk[32];

} sm4_ctx;



void sm4_key_schedule(
        sm4_ctx *ctx,
        const uint8_t key[16]
);


void sm4_encrypt_block(
        const sm4_ctx *ctx,
        const uint8_t in[16],
        uint8_t out[16]
);


void sm4_decrypt_block(
        const sm4_ctx *ctx,
        const uint8_t in[16],
        uint8_t out[16]
);


/*
 * T-table optimized
 */


void sm4_ttable_init();


void sm4_ttable_key_schedule(
        sm4_ctx *ctx,
        const uint8_t key[16]
);


void sm4_ttable_encrypt_block(
        const sm4_ctx *ctx,
        const uint8_t in[16],
        uint8_t out[16]
);


#endif
