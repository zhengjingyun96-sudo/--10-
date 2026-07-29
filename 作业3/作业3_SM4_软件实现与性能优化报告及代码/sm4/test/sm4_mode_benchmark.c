#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>


#include "sm4.h"
#include "sm4_ctr4.h"
#include "sm4_gcm_fast.h"
#include "sm4_xts_fast.h"



#define TEST_SIZE   (256*1024*1024)


#define MB(x) ((double)(x)/1024.0/1024.0)



static uint8_t *plain;
static uint8_t *cipher;



/*
 * 时间函数
 */

static double get_time()
{

    struct timespec ts;


    clock_gettime(
        CLOCK_MONOTONIC,
        &ts);


    return
        ts.tv_sec+
        ts.tv_nsec/1000000000.0;

}




static void print_result(
        const char *name,
        uint32_t bytes,
        double sec)
{

    printf(
        "%-20s : %8.2f MB/s  (%6.3fs)\n",
        name,
        MB(bytes)/sec,
        sec);

}




/*
 *
 * SM4 CTR benchmark
 *
 */

static void bench_ctr()
{

    uint8_t key[16]={0};


    uint8_t ctr[16]={0};


    SM4_CTX ctx;



    sm4_setkey(
        &ctx,
        key);



    double start =
        get_time();



    sm4_ctr_encrypt_4way(
        &ctx,
        ctr,
        plain,
        cipher,
        TEST_SIZE);



    double end =
        get_time();



    print_result(
        "SM4-CTR-4way",
        TEST_SIZE,
        end-start);

}





/*
 *
 * SM4-GCM benchmark
 *
 */

static void bench_gcm()
{

    uint8_t key[16]={0};

    uint8_t iv[12]={0};

    uint8_t tag[16];


    SM4_GCM_FAST_CTX ctx;



    double start =
        get_time();



    sm4_gcm_fast_init(
        &ctx,
        key,
        iv);



    sm4_gcm_fast_encrypt(
        &ctx,
        plain,
        cipher,
        TEST_SIZE);



    sm4_gcm_fast_tag(
        &ctx,
        tag);



    double end =
        get_time();



    print_result(
        "SM4-GCM-fast",
        TEST_SIZE,
        end-start);



}




/*
 *
 * SM4-XTS benchmark
 *
 */

static void bench_xts()
{

    uint8_t key[32]={0};


    SM4_XTS_CTX ctx;



    sm4_xts_init(
        &ctx,
        key);



    double start =
        get_time();



    sm4_xts_encrypt(
        &ctx,
        0,
        plain,
        cipher,
        TEST_SIZE);



    double end =
        get_time();



    print_result(
        "SM4-XTS-fast",
        TEST_SIZE,
        end-start);


}





int main()
{

    printf(
        "\n============================\n");

    printf(
        "SM4 Mode Benchmark\n");


    printf(
        "Size : %.2f MB\n",
        MB(TEST_SIZE));


    printf(
        "============================\n\n");




    plain =
        aligned_alloc(
            64,
            TEST_SIZE);



    cipher =
        aligned_alloc(
            64,
            TEST_SIZE);



    if(!plain||!cipher)
    {
        printf(
            "memory error\n");

        return -1;
    }



    /*
     * 初始化测试数据
     */

    for(uint32_t i=0;i<TEST_SIZE;i++)
    {
        plain[i]
            =
            (uint8_t)i;
    }




    memset(
        cipher,
        0,
        TEST_SIZE);



    bench_ctr();


    bench_gcm();


    bench_xts();



    free(plain);

    free(cipher);



    return 0;

}
