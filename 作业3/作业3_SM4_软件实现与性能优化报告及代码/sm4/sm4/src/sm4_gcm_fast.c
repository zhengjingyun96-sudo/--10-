#include "sm4_gcm_fast.h"
#include "sm4_ctr4.h"

#include <string.h>



/*
 * GCM counter:
 *
 * J0 = IV || 00000001
 *
 * CTR = inc32(J0)
 *
 */


static void inc32(
        uint8_t ctr[16])
{

    uint32_t n;


    n =
        ((uint32_t)ctr[12]<<24) |
        ((uint32_t)ctr[13]<<16) |
        ((uint32_t)ctr[14]<<8)  |
        ctr[15];


    n++;


    ctr[12]=n>>24;
    ctr[13]=n>>16;
    ctr[14]=n>>8;
    ctr[15]=n;

}



/*
 * 生成GHASH长度块
 *
 * [AAD bits][Cipher bits]
 */
static void gcm_length_block(
        SM4_GCM_FAST_CTX *ctx,
        uint8_t block[16])
{

    uint64_t a =
        ctx->aad_len * 8;


    uint64_t c =
        ctx->text_len * 8;



    for(int i=0;i<8;i++)
    {

        block[i]
            =
            (uint8_t)
            (a>>(56-i*8));


        block[8+i]
            =
            (uint8_t)
            (c>>(56-i*8));

    }

}



/*
 * GHASH AAD
 */
void sm4_gcm_fast_aad(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t *aad,
        uint32_t len)
{

    ghash4_update(
        &ctx->ghash,
        aad,
        len);


    ctx->aad_len+=len;

}






/*
 * 初始化
 *
 * H = SM4_K(0^128)
 *
 */
void sm4_gcm_fast_init(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t key[16],
        const uint8_t iv[12])
{

    uint8_t zero[16]={0};

    uint8_t H[16];



    memset(
        ctx,
        0,
        sizeof(*ctx));



    /*
     * SM4 key schedule
     */
    sm4_setkey(
        &ctx->sm4,
        key);



    /*
     * H
     */
    sm4_encrypt(
        &ctx->sm4,
        zero,
        H);



    /*
     * 初始化GHASH表
     */
    ghash4_init(
        &ctx->ghash,
        H);



    /*
     * J0:
     *
     * IV(96bit)
     * +
     * 00000001
     */
    memcpy(
        ctx->J0,
        iv,
        12);


    ctx->J0[12]=0;
    ctx->J0[13]=0;
    ctx->J0[14]=0;
    ctx->J0[15]=1;



    memcpy(
        ctx->ctr,
        ctx->J0,
        16);

}




/*
 * SM4-GCM加密
 *
 * CTR4 + GHASH
 */
void sm4_gcm_fast_encrypt(
        SM4_GCM_FAST_CTX *ctx,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len)
{


    uint32_t blocks;



    /*
     * 64 byte四路处理
     */
    while(len>=64)
    {

        /*
         * CTR:
         *
         * ctr+1
         * ctr+2
         * ctr+3
         * ctr+4
         *
         */
        sm4_ctr_encrypt_4way(
            &ctx->sm4,
            ctx->ctr,
            in,
            out,
            64);



        /*
         * GHASH ciphertext
         */
        ghash4_update(
            &ctx->ghash,
            out,
            64);



        ctx->text_len+=64;


        in+=64;
        out+=64;
        len-=64;

    }




    /*
     * 剩余16字节块
     */
    blocks=len/16;


    for(uint32_t i=0;i<blocks;i++)
    {

        uint8_t ks[16];


        inc32(ctx->ctr);


        sm4_encrypt(
            &ctx->sm4,
            ctx->ctr,
            ks);



        for(int j=0;j<16;j++)
        {
            out[j]
            =
            in[j]^ks[j];
        }



        ghash4_update(
            &ctx->ghash,
            out,
            16);



        ctx->text_len+=16;


        in+=16;
        out+=16;

    }



    /*
     * 尾部不足16字节
     */
    if(len&15)
    {

        uint8_t ks[16];


        inc32(ctx->ctr);


        sm4_encrypt(
            &ctx->sm4,
            ctx->ctr,
            ks);



        for(uint32_t i=0;i<(len&15);i++)
        {
            out[i]
            =
            in[i]^ks[i];
        }



        ghash4_update(
            &ctx->ghash,
            out,
            len&15);



        ctx->text_len+=len&15;

    }


}





/*
 * 生成认证Tag
 *
 * Tag =
 *
 * E(K,J0)
 *
 * XOR
 *
 * GHASH
 */
void sm4_gcm_fast_tag(
        SM4_GCM_FAST_CTX *ctx,
        uint8_t tag[16])
{


    uint8_t len_block[16];


    uint8_t S[16];


    uint8_t e0[16];



    /*
     * GHASH length
     */
    gcm_length_block(
        ctx,
        len_block);



    ghash4_update(
        &ctx->ghash,
        len_block,
        16);



    ghash4_final(
        &ctx->ghash,
        S);



    /*
     * E(K,J0)
     */
    sm4_encrypt(
        &ctx->sm4,
        ctx->J0,
        e0);



    /*
     * Tag
     */
    for(int i=0;i<16;i++)
    {
        tag[i]
        =
        e0[i]^S[i];
    }

}

