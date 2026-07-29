#ifndef SM4_H
#define SM4_H

#include <stdint.h>

#define SM4_BLOCK_SIZE 16
#define SM4_ROUNDS 32


typedef struct {

    uint32_t rk[32];

} SM4_CTX;



void sm4_setkey(
        SM4_CTX *ctx,
        const uint8_t key[16]
);


void sm4_encrypt(
        const SM4_CTX *ctx,
        const uint8_t in[16],
        uint8_t out[16]
);


void sm4_decrypt(
        const SM4_CTX *ctx,
        const uint8_t in[16],
        uint8_t out[16]
);


#endif
