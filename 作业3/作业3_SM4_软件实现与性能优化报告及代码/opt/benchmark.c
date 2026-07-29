#include "sm4.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>


#define TEST_BLOCKS 655360000


uint8_t key[16]=
{
0x01,0x23,0x45,0x67,
0x89,0xab,0xcd,0xef,
0xfe,0xdc,0xba,0x98,
0x76,0x54,0x32,0x10
};


uint8_t input[16]=
{
0x01,0x23,0x45,0x67,
0x89,0xab,0xcd,0xef,
0xfe,0xdc,0xba,0x98,
0x76,0x54,0x32,0x10
};


uint8_t output[16];



double get_time()
{
    struct timespec ts;

    clock_gettime(
        CLOCK_MONOTONIC,
        &ts
    );

    return ts.tv_sec +
        ts.tv_nsec/1000000000.0;
}



void benchmark_basic(sm4_ctx *ctx)
{
    double start,end;


    start=get_time();


    for(int i=0;i<TEST_BLOCKS;i++)
    {
        sm4_encrypt_block(
            ctx,
            input,
            output
        );
    }


    end=get_time();


    double sec=end-start;


    double mb=
        (double)TEST_BLOCKS*16/
        (1024*1024);


    printf("\nSM4 Basic\n");

    printf(
        "Processed %.2f MB\n",
        mb
    );


    printf(
        "Time %.3f s\n",
        sec
    );


    printf(
        "Speed %.2f MB/s\n",
        mb/sec
    );

}




void benchmark_ttable(sm4_ctx *ctx)
{
    double start,end;


    start=get_time();


    for(int i=0;i<TEST_BLOCKS;i++)
    {

        sm4_ttable_encrypt_block(
            ctx,
            input,
            output
        );

    }


    end=get_time();


    double sec=end-start;


    double mb=
        (double)TEST_BLOCKS*16/
        (1024*1024);



    printf("\nSM4 T-table\n");


    printf(
        "Processed %.2f MB\n",
        mb
    );


    printf(
        "Time %.3f s\n",
        sec
    );


    printf(
        "Speed %.2f MB/s\n",
        mb/sec
    );

}




int main()
{

    sm4_ctx ctx;


    sm4_key_schedule(
        &ctx,
        key
    );


    sm4_ttable_init();



    benchmark_basic(
        &ctx
    );


    benchmark_ttable(
        &ctx
    );



    return 0;
}
