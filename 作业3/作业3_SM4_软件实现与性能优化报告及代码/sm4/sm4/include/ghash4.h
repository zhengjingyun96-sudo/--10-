#ifndef GHASH4_H
#define GHASH4_H

#include <stdint.h>


typedef struct
{

    uint8_t Htable[16][16];

    uint8_t Y[16];


}GHASH4_CTX;



void ghash4_init(
        GHASH4_CTX *ctx,
        const uint8_t H[16]
);



void ghash4_update(
        GHASH4_CTX *ctx,
        const uint8_t *data,
        uint32_t len
);



void ghash4_final(
        GHASH4_CTX *ctx,
        uint8_t out[16]
);


#endif
