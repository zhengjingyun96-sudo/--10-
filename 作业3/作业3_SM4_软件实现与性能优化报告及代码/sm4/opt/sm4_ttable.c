#include "sm4.h"


static uint32_t T0[256];
static uint32_t T1[256];
static uint32_t T2[256];
static uint32_t T3[256];


extern const uint8_t Sbox[256];



static uint32_t rol32(
        uint32_t x,
        int n)
{
    return (x<<n)|(x>>(32-n));
}



void sm4_ttable_init()
{

    for(int i=0;i<256;i++)
    {

        uint32_t b=Sbox[i];

        uint32_t x=
        b<<24;

        T0[i]=
        x^rol32(x,2)^rol32(x,10)^
        rol32(x,18)^rol32(x,24);


        x=b<<16;

        T1[i]=
        x^rol32(x,2)^rol32(x,10)^
        rol32(x,18)^rol32(x,24);


        x=b<<8;

        T2[i]=
        x^rol32(x,2)^rol32(x,10)^
        rol32(x,18)^rol32(x,24);


        x=b;

        T3[i]=
        x^rol32(x,2)^rol32(x,10)^
        rol32(x,18)^rol32(x,24);

    }

}



static uint32_t TT(uint32_t x)
{

    return
    T0[x>>24]^
    T1[(x>>16)&255]^
    T2[(x>>8)&255]^
    T3[x&255];

}



void sm4_ttable_encrypt_block(
        const sm4_ctx *ctx,
        const uint8_t in[16],
        uint8_t out[16])
{


    uint32_t X[36];


    for(int i=0;i<4;i++)
    {
        X[i]=
        ((uint32_t)in[4*i]<<24)|
        ((uint32_t)in[4*i+1]<<16)|
        ((uint32_t)in[4*i+2]<<8)|
        in[4*i+3];
    }



    for(int i=0;i<32;i++)
    {

        X[i+4]=
        X[i]^TT(
        X[i+1]^
        X[i+2]^
        X[i+3]^
        ctx->rk[i]);

    }



    for(int i=0;i<4;i++)
    {
        uint32_t x=X[35-i];

        out[4*i]=x>>24;
        out[4*i+1]=x>>16;
        out[4*i+2]=x>>8;
        out[4*i+3]=x;
    }

}

