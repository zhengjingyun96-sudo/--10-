#include "ghash4.h"
#include <string.h>


#define REDUCE 0xe100000000000000ULL



static void gf_shift4(
        uint8_t x[16])
{

    int carry=0;


    for(int i=0;i<16;i++)
    {

        int n=x[i];


        x[i]=(n>>4)|(carry<<4);


        carry=n&0xf;

    }


    if(carry)
    {
        x[0]^=0xe1;
    }

}
static void gf_mul_bit(
        const uint8_t X[16],
        const uint8_t Y[16],
        uint8_t out[16])
{

    uint8_t Z[16]={0};

    uint8_t V[16];

    memcpy(V,Y,16);



    for(int i=0;i<128;i++)
    {

        if((X[i/8]>>(7-i%8))&1)
        {
            for(int j=0;j<16;j++)
                Z[j]^=V[j];
        }


        int lsb=V[15]&1;


        for(int j=15;j>0;j--)
        {
            V[j]=(V[j]>>1)|
                 ((V[j-1]&1)<<7);
        }


        V[0]>>=1;


        if(lsb)
            V[0]^=0xe1;

    }


    memcpy(out,Z,16);
}




void ghash4_init(
        GHASH4_CTX *ctx,
        const uint8_t H[16])
{

    memset(ctx,0,sizeof(*ctx));


    for(int i=0;i<16;i++)
    {

        uint8_t v[16]={0};


        v[15]=i;


        gf_mul_bit(
            v,
            H,
            ctx->Htable[i]);

    }

}
static void gf_mul4(
        GHASH4_CTX *ctx,
        uint8_t X[16])
{

    uint8_t Z[16]={0};


    for(int i=0;i<32;i++)
    {

        /*
         * 高4bit
         */
        int nibble;


        if(i%2==0)
            nibble=X[i/2]>>4;
        else
            nibble=X[i/2]&0xf;



        /*
         * Z * x^4
         */
        gf_shift4(Z);



        /*
         * 加表
         */
        for(int j=0;j<16;j++)
        {
            Z[j]^=
            ctx->Htable[nibble][j];
        }

    }


    memcpy(X,Z,16);

}
void ghash4_update(
        GHASH4_CTX *ctx,
        const uint8_t *data,
        uint32_t len)
{

    uint8_t block[16];


    while(len>=16)
    {

        for(int i=0;i<16;i++)
            ctx->Y[i]^=data[i];


        gf_mul4(
            ctx,
            ctx->Y);



        data+=16;
        len-=16;
    }



    if(len)
    {

        memset(block,0,16);

        memcpy(block,data,len);


        for(int i=0;i<16;i++)
            ctx->Y[i]^=block[i];


        gf_mul4(
            ctx,
            ctx->Y);

    }

}



void ghash4_final(
        GHASH4_CTX *ctx,
        uint8_t out[16])
{

    memcpy(
        out,
        ctx->Y,
        16);

}

