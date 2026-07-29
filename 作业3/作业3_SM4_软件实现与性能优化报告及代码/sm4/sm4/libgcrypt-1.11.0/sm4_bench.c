#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <gcrypt.h>

#define SIZE (1024*1024*100)      // 100 MB
#define TEST_BLOCKS 100000000

int main()
{
    unsigned char key[16] = {
        0x01,0x02,0x03,0x04, 0x05,0x06,0x07,0x08,
        0x09,0x0a,0x0b,0x0c, 0x0d,0x0e,0x0f,0x10
    };

    unsigned char *plain  = malloc(SIZE);
    unsigned char *cipher = malloc(SIZE);
    if (!plain || !cipher) {
        fprintf(stderr, "Memory allocation failed\n");
        return 1;
    }
    memset(plain, 0x11, SIZE);

    gcry_cipher_hd_t hd;
    gcry_check_version(NULL);
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    gcry_cipher_open(&hd, GCRY_CIPHER_SM4, GCRY_CIPHER_MODE_ECB, 0);
    gcry_cipher_setkey(hd, key, 16);

    /* ---------- 新增：解密验证 ---------- */
    unsigned char *decrypted = malloc(SIZE);
    if (!decrypted) {
        fprintf(stderr, "Memory allocation for decrypted failed\n");
        return 1;
    }

    // 加密一次，得到密文
    gcry_cipher_encrypt(hd, cipher, SIZE, plain, SIZE);
    // 解密，得到解密后的明文
    gcry_cipher_decrypt(hd, decrypted, SIZE, cipher, SIZE);

    // 比较原始明文与解密结果
    if (memcmp(plain, decrypted, SIZE) == 0) {
        printf("Verification: PASSED\n");
    } else {
        printf("Verification: FAILED\n");
        // 可以在这里退出或继续，但通常出错应中断
        // return 1;
    }

    // 释放验证用的缓冲区（不影响后续性能测试）
    free(decrypted);
    /* ---------- 验证结束 ---------- */

    // 性能测试：循环加密 100 次，每次 100MB
    clock_t start = clock();
    for (int i = 0; i < 100; i++) {
        gcry_cipher_encrypt(hd, cipher, SIZE, plain, SIZE);
    }
    clock_t end = clock();

    double sec = (double)(end - start) / CLOCKS_PER_SEC;
    double mb  = (double)SIZE * 100 / 1024 / 1024;   // 总处理数据量 (MB)
    printf("Processed %.2f MB\n", mb);
    printf("Time %.3f s\n", sec);
    printf("Speed %.2f MB/s\n", mb / sec);

    gcry_cipher_close(hd);
    free(plain);
    free(cipher);
    return 0;
}
