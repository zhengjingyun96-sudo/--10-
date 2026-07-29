#ifndef SM4_CTR_H
#define SM4_CTR_H

#include "sm4.h"
#include <stdint.h>


void sm4_ctr_encrypt_4way(
        SM4_CTX *ctx,
        uint8_t ctr[16],
        const uint8_t *in,
        uint8_t *out,
        uint32_t len
);


#endif
