#ifndef SM4_XTS_FAST_H
#define SM4_XTS_FAST_H

#include "sm4.h"
#include <stdint.h>


typedef struct
{
    SM4_CTX data_key;     // K1

    SM4_CTX tweak_key;    // K2

}SM4_XTS_CTX;



void sm4_xts_init(
        SM4_XTS_CTX *ctx,
        const uint8_t key[32]);



int sm4_xts_encrypt(
        SM4_XTS_CTX *ctx,
        uint64_t sector,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len);



int sm4_xts_decrypt(
        SM4_XTS_CTX *ctx,
        uint64_t sector,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len);



#endif
