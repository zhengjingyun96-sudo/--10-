#ifndef SM4_GCM_FAST_H
#define SM4_GCM_FAST_H


#include "sm4.h"
#include "ghash4.h"



typedef struct
{

    SM4_CTX sm4;


    GHASH4_CTX ghash;


    uint8_t J0[16];


    uint8_t ctr[16];


    uint64_t aad_len;


    uint64_t text_len;


}SM4_GCM_FAST_CTX;




void sm4_gcm_fast_init(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t key[16],
        const uint8_t iv[12]);



void sm4_gcm_fast_aad(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t *aad,
        uint32_t len);



void sm4_gcm_fast_encrypt(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len);



void sm4_gcm_fast_tag(
        SM4_GCM_FAST_CTX *ctx,
        uint8_t tag[16]);



#endif
