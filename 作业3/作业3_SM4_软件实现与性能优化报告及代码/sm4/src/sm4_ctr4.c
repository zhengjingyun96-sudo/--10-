#include "sm4_ctr4.h"
#include <string.h>



static inline void ctr_inc64(uint8_t ctr[16])
{

    uint64_t *p =
        (uint64_t *)(ctr+8);


    (*p)++;

}



static inline void ctr_add(
        uint8_t dst[16],
        const uint8_t src[16],
        uint64_t n)
{

    memcpy(dst,src,16);


    uint64_t *p =
        (uint64_t *)(dst+8);


    *p += n;

}



void sm4_ctr_encrypt_4way(
        SM4_CTX *ctx,
        uint8_t ctr[16],
        const uint8_t *in,
        uint8_t *out,
        uint32_t len)
{

    uint8_t c0[16];
    uint8_t c1[16];
    uint8_t c2[16];
    uint8_t c3[16];


    uint8_t k0[16];
    uint8_t k1[16];
    uint8_t k2[16];
    uint8_t k3[16];



    /*
     * 四路并行处理
     */
    while(len >= 64)
    {


        /*
         * 生成四个counter
         */
        ctr_add(c0,ctr,0);
        ctr_add(c1,ctr,1);
        ctr_add(c2,ctr,2);
        ctr_add(c3,ctr,3);



        /*
         * 四次SM4独立执行
         *
         * 编译器可以自动调度流水线
         */
        sm4_encrypt(
            ctx,
            c0,
            k0);


        sm4_encrypt(
            ctx,
            c1,
            k1);


        sm4_encrypt(
            ctx,
            c2,
            k2);


        sm4_encrypt(
            ctx,
            c3,
            k3);



        /*
         * XOR
         */
        for(int i=0;i<16;i++)
        {

            out[i]
                =in[i]^k0[i];


            out[16+i]
                =in[16+i]^k1[i];


            out[32+i]
                =in[32+i]^k2[i];


            out[48+i]
                =in[48+i]^k3[i];

        }



        /*
         * counter +=4
         */
        ctr_add(
            ctr,
            ctr,
            4);



        in  +=64;
        out +=64;
        len -=64;

    }



    /*
     * 剩余完整块
     */
    while(len>=16)
    {

        uint8_t ks[16];


        sm4_encrypt(
            ctx,
            ctr,
            ks);



        for(int i=0;i<16;i++)
            out[i]=in[i]^ks[i];


        ctr_inc64(ctr);


        in+=16;
        out+=16;
        len-=16;

    }



    /*
     * 尾部不足16字节
     */
    if(len)
    {

        uint8_t ks[16];


        sm4_encrypt(
            ctx,
            ctr,
            ks);



        for(uint32_t i=0;i<len;i++)
        {
            out[i]=in[i]^ks[i];
        }

    }

}
