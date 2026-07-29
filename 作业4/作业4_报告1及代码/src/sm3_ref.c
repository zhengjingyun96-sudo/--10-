#include "sm3.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint32_t rotate_left32(
    uint32_t value,
    unsigned count
)
{
    count &= 31U;

    if (count == 0U) {
        return value;
    }

    return
        (value << count) |
        (value >> (32U - count));
}

static uint32_t load_be32(
    const uint8_t input[4]
)
{
    return
        ((uint32_t)input[0] << 24) |
        ((uint32_t)input[1] << 16) |
        ((uint32_t)input[2] << 8) |
        (uint32_t)input[3];
}

static void store_be32(
    uint8_t output[4],
    uint32_t value
)
{
    output[0] =
        (uint8_t)(value >> 24);

    output[1] =
        (uint8_t)(value >> 16);

    output[2] =
        (uint8_t)(value >> 8);

    output[3] =
        (uint8_t)value;
}

static void store_be64(
    uint8_t output[8],
    uint64_t value
)
{
    output[0] =
        (uint8_t)(value >> 56);

    output[1] =
        (uint8_t)(value >> 48);

    output[2] =
        (uint8_t)(value >> 40);

    output[3] =
        (uint8_t)(value >> 32);

    output[4] =
        (uint8_t)(value >> 24);

    output[5] =
        (uint8_t)(value >> 16);

    output[6] =
        (uint8_t)(value >> 8);

    output[7] =
        (uint8_t)value;
}

static uint32_t permutation_p0(
    uint32_t value
)
{
    return
        value ^
        rotate_left32(value, 9U) ^
        rotate_left32(value, 17U);
}

static uint32_t permutation_p1(
    uint32_t value
)
{
    return
        value ^
        rotate_left32(value, 15U) ^
        rotate_left32(value, 23U);
}

static uint32_t function_ff(
    uint32_t x,
    uint32_t y,
    uint32_t z,
    unsigned round
)
{
    if (round <= 15U) {
        return x ^ y ^ z;
    }

    return
        (x & y) |
        (x & z) |
        (y & z);
}

static uint32_t function_gg(
    uint32_t x,
    uint32_t y,
    uint32_t z,
    unsigned round
)
{
    if (round <= 15U) {
        return x ^ y ^ z;
    }

    return
        (x & y) |
        ((~x) & z);
}

static void sm3_compress(
    uint32_t state[8],
    const uint8_t block[SM3_BLOCK_SIZE]
)
{
    uint32_t words[68];
    uint32_t derived_words[64];

    for (size_t i = 0; i < 16U; ++i) {
        words[i] =
            load_be32(&block[i * 4U]);
    }

    for (size_t i = 16U; i < 68U; ++i) {
        const uint32_t temporary =
            words[i - 16U] ^
            words[i - 9U] ^
            rotate_left32(
                words[i - 3U],
                15U
            );

        words[i] =
            permutation_p1(temporary) ^
            rotate_left32(
                words[i - 13U],
                7U
            ) ^
            words[i - 6U];
    }

    for (size_t i = 0; i < 64U; ++i) {
        derived_words[i] =
            words[i] ^
            words[i + 4U];
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (unsigned round = 0U;
         round < 64U;
         ++round) {
        const uint32_t constant =
            round <= 15U
                ? UINT32_C(0x79cc4519)
                : UINT32_C(0x7a879d8a);

        const uint32_t rotated_a =
            rotate_left32(a, 12U);

        const uint32_t ss1 =
            rotate_left32(
                rotated_a +
                e +
                rotate_left32(
                    constant,
                    round
                ),
                7U
            );

        const uint32_t ss2 =
            ss1 ^ rotated_a;

        const uint32_t tt1 =
            function_ff(
                a,
                b,
                c,
                round
            ) +
            d +
            ss2 +
            derived_words[round];

        const uint32_t tt2 =
            function_gg(
                e,
                f,
                g,
                round
            ) +
            h +
            ss1 +
            words[round];

        d = c;
        c = rotate_left32(b, 9U);
        b = a;
        a = tt1;

        h = g;
        g = rotate_left32(f, 19U);
        f = e;
        e = permutation_p0(tt2);
    }

    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
    state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;
}

int sm3_init(
    sm3_ctx *ctx
)
{
    if (ctx == NULL) {
        return -1;
    }

    static const uint32_t initial_state[8] = {
        UINT32_C(0x7380166f),
        UINT32_C(0x4914b2b9),
        UINT32_C(0x172442d7),
        UINT32_C(0xda8a0600),
        UINT32_C(0xa96f30bc),
        UINT32_C(0x163138aa),
        UINT32_C(0xe38dee4d),
        UINT32_C(0xb0fb0e4e)
    };

    memcpy(
        ctx->state,
        initial_state,
        sizeof(initial_state)
    );

    ctx->total_length = 0U;
    ctx->buffer_length = 0U;

    memset(
        ctx->buffer,
        0,
        sizeof(ctx->buffer)
    );

    return 0;
}

int sm3_update(
    sm3_ctx *ctx,
    const uint8_t *data,
    size_t length
)
{
    if (ctx == NULL) {
        return -1;
    }

    if (length != 0U &&
        data == NULL) {
        return -1;
    }

    if ((uint64_t)length >
        UINT64_MAX - ctx->total_length) {
        return -1;
    }

    ctx->total_length +=
        (uint64_t)length;

    if (ctx->buffer_length != 0U) {
        const size_t available =
            SM3_BLOCK_SIZE -
            ctx->buffer_length;

        const size_t copied =
            length < available
                ? length
                : available;

        memcpy(
            &ctx->buffer[ctx->buffer_length],
            data,
            copied
        );

        ctx->buffer_length += copied;
        data += copied;
        length -= copied;

        if (ctx->buffer_length ==
            SM3_BLOCK_SIZE) {
            sm3_compress(
                ctx->state,
                ctx->buffer
            );

            ctx->buffer_length = 0U;
        }
    }

    while (length >= SM3_BLOCK_SIZE) {
        sm3_compress(
            ctx->state,
            data
        );

        data += SM3_BLOCK_SIZE;
        length -= SM3_BLOCK_SIZE;
    }

    if (length != 0U) {
        memcpy(
            ctx->buffer,
            data,
            length
        );

        ctx->buffer_length = length;
    }

    return 0;
}

int sm3_final(
    sm3_ctx *ctx,
    uint8_t digest[SM3_DIGEST_SIZE]
)
{
    if (ctx == NULL ||
        digest == NULL) {
        return -1;
    }

    const uint64_t bit_length =
        ctx->total_length * UINT64_C(8);

    size_t position =
        ctx->buffer_length;

    ctx->buffer[position++] = 0x80U;

    if (position > 56U) {
        memset(
            &ctx->buffer[position],
            0,
            SM3_BLOCK_SIZE - position
        );

        sm3_compress(
            ctx->state,
            ctx->buffer
        );

        position = 0U;
    }

    memset(
        &ctx->buffer[position],
        0,
        56U - position
    );

    store_be64(
        &ctx->buffer[56],
        bit_length
    );

    sm3_compress(
        ctx->state,
        ctx->buffer
    );

    for (size_t i = 0; i < 8U; ++i) {
        store_be32(
            &digest[i * 4U],
            ctx->state[i]
        );
    }

    memset(
        ctx,
        0,
        sizeof(*ctx)
    );

    return 0;
}

int sm3_hash(
    const uint8_t *data,
    size_t length,
    uint8_t digest[SM3_DIGEST_SIZE]
)
{
    if (digest == NULL) {
        return -1;
    }

    if (length != 0U &&
        data == NULL) {
        return -1;
    }

    sm3_ctx ctx;

    if (sm3_init(&ctx) != 0 ||
        sm3_update(
            &ctx,
            data,
            length
        ) != 0 ||
        sm3_final(
            &ctx,
            digest
        ) != 0) {
        return -1;
    }

    return 0;
}
