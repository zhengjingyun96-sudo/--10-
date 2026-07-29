#include "sm4_xts_fast.h"

#include <string.h>


/*
 * XTS GF(2^128)
 *
 * alpha multiply
 *
 * polynomial:
 *
 * x^128+x^7+x^2+x+1
 *
 */


static inline void xts_mul_alpha(
        uint8_t T[16])
{
    uint8_t carry = 0;


    for(int i=0;i<16;i++)
    {
        uint8_t c =
            T[i] >> 7;


        T[i] =
            (T[i]<<1)|carry;


        carry=c;
    }


    if(carry)
        T[0]^=0x87;
}



static inline void xor_block(
        uint8_t *a,
        const uint8_t *b)
{
    for(int i=0;i<16;i++)
        a[i]^=b[i];
}




/*
 * 生成初始tweak
 *
 * T0=SM4(K2,sector)
 */

static void xts_init_tweak(
        SM4_XTS_CTX *ctx,
        uint64_t sector,
        uint8_t T[16])
{

    memset(
        T,
        0,
        16);


    T[0]=sector;
    T[1]=sector>>8;
    T[2]=sector>>16;
    T[3]=sector>>24;

    T[4]=sector>>32;
    T[5]=sector>>40;
    T[6]=sector>>48;
    T[7]=sector>>56;



    sm4_encrypt(
        &ctx->tweak_key,
        T,
        T);
}




void sm4_xts_init(
        SM4_XTS_CTX *ctx,
        const uint8_t key[32])
{

    /*
     * K1
     */
    sm4_setkey(
        &ctx->data_key,
        key);



    /*
     * K2
     */
    sm4_setkey(
        &ctx->tweak_key,
        key+16);

}




/*
 * 单block XTS加密
 */

static void xts_encrypt_block(
        SM4_XTS_CTX *ctx,
        const uint8_t in[16],
        uint8_t out[16],
        uint8_t tweak[16])
{

    uint8_t tmp[16];


    memcpy(
        tmp,
        in,
        16);



    xor_block(
        tmp,
        tweak);



    sm4_encrypt(
        &ctx->data_key,
        tmp,
        tmp);



    xor_block(
        tmp,
        tweak);



    memcpy(
        out,
        tmp,
        16);

}



/*
 * 单block解密
 */

static void xts_decrypt_block(
        SM4_XTS_CTX *ctx,
        const uint8_t in[16],
        uint8_t out[16],
        uint8_t tweak[16])
{

    uint8_t tmp[16];


    memcpy(
        tmp,
        in,
        16);


    xor_block(
        tmp,
        tweak);



    sm4_decrypt(
        &ctx->data_key,
        tmp,
        tmp);



    xor_block(
        tmp,
        tweak);



    memcpy(
        out,
        tmp,
        16);

}



/*
 * 四路加密
 *
 * 64 bytes
 */
 
 
void sm4_encrypt4(
        SM4_CTX *ctx,
        uint8_t in[4][16],
        uint8_t out[4][16])
{

    sm4_encrypt(
        ctx,
        in[0],
        out[0]);


    sm4_encrypt(
        ctx,
        in[1],
        out[1]);


    sm4_encrypt(
        ctx,
        in[2],
        out[2]);


    sm4_encrypt(
        ctx,
        in[3],
        out[3]);

}

static void xts_encrypt4(
        SM4_XTS_CTX *ctx,
        const uint8_t *in,
        uint8_t *out,
        uint8_t tweak[16])
{

    uint8_t t[4][16];

    uint8_t buf[4][16];



    memcpy(
        t[0],
        tweak,
        16);



    for(int i=1;i<4;i++)
    {
        memcpy(
            t[i],
            t[i-1],
            16);

        xts_mul_alpha(
            t[i]);
    }



    for(int i=0;i<4;i++)
    {

        memcpy(
            buf[i],
            in+i*16,
            16);


        xor_block(
            buf[i],
            t[i]);

    }



    /*
     * SM4四路
     */
    sm4_encrypt4(
        &ctx->data_key,
        buf,
        buf);



    for(int i=0;i<4;i++)
    {

        xor_block(
            buf[i],
            t[i]);


        memcpy(
            out+i*16,
            buf[i],
            16);

    }



    /*
     * 更新tweak
     */

    memcpy(
        tweak,
        t[3],
        16);


    xts_mul_alpha(
        tweak);

}



/*
 * 加密
 */

int sm4_xts_encrypt(
        SM4_XTS_CTX *ctx,
        uint64_t sector,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len)
{

    if(len<16)
        return -1;



    uint8_t tweak[16];


    xts_init_tweak(
        ctx,
        sector,
        tweak);



    uint32_t full =
        len/16;


    uint32_t rem =
        len%16;



    /*
     * 4-way
     */

    while(full>=4)
    {

        xts_encrypt4(
            ctx,
            in,
            out,
            tweak);


        in+=64;
        out+=64;

        full-=4;

    }



    /*
     * 普通block
     */

    while(full)
    {

        xts_encrypt_block(
            ctx,
            in,
            out,
            tweak);


        xts_mul_alpha(
            tweak);


        in+=16;
        out+=16;

        full--;

    }



    /*
     * CTS
     */

    if(rem)
    {

        uint8_t last[16];


        uint8_t tmp[16];


        /*
         * 加密最后完整块
         */

        memcpy(
            last,
            in,
            16);



        xts_encrypt_block(
            ctx,
            last,
            tmp,
            tweak);



        /*
         * stealing
         */

        memcpy(
            out,
            tmp,
            rem);



        memcpy(
            last,
            tmp+rem,
            16-rem);



        memcpy(
            last+16-rem,
            in+rem,
            rem);



        xts_mul_alpha(
            tweak);



        xts_encrypt_block(
            ctx,
            last,
            out+rem,
            tweak);

    }


    return 0;

}






/*
 * 解密
 */

int sm4_xts_decrypt(
        SM4_XTS_CTX *ctx,
        uint64_t sector,
        const uint8_t *in,
        uint8_t *out,
        uint32_t len)
{

    if(len<16)
        return -1;



    uint8_t tweak[16];


    xts_init_tweak(
        ctx,
        sector,
        tweak);



    uint32_t blocks =
        len/16;


    uint32_t rem =
        len%16;



    while(blocks)
    {

        xts_decrypt_block(
            ctx,
            in,
            out,
            tweak);



        xts_mul_alpha(
            tweak);


        in+=16;
        out+=16;

        blocks--;

    }



    if(rem)
        return -2;



    return 0;

}

