#include "modes.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * 将 128 位计数器视为大端整数并加 1。
 *
 * 例如：
 * 0000...00ff -> 0000...0100
 */
static void increment_counter_be(
    uint8_t counter[16]
)
{
    for (size_t position = 16;
         position > 0;
         --position) {
        const size_t index = position - 1;

        counter[index] =
            (uint8_t)(counter[index] + 1U);

        if (counter[index] != 0U) {
            break;
        }
    }
}

static void xor_bytes(
    const uint8_t *input,
    const uint8_t *keystream,
    uint8_t *output,
    size_t length
)
{
    for (size_t i = 0; i < length; ++i) {
        output[i] =
            (uint8_t)(input[i] ^ keystream[i]);
    }
}

static int validate_parameters(
    const void *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (ctx == NULL ||
        initial_counter == NULL) {
        return -1;
    }

    if (length > 0U &&
        (input == NULL || output == NULL)) {
        return -1;
    }

    return 0;
}

int aes128_ctr_ref_crypt(
    const aes128_ref_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (validate_parameters(
            ctx,
            initial_counter,
            input,
            output,
            length
        ) != 0) {
        return -1;
    }

    uint8_t counter[16];
    uint8_t keystream[16];

    memcpy(counter, initial_counter, 16);

    size_t offset = 0;

    while ((length - offset) >= 16U) {
        aes128_ref_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            16
        );

        increment_counter_be(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_ref_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            length - offset
        );
    }

    return 0;
}

int aes128_ctr_ttable_crypt(
    const aes128_ttable_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (validate_parameters(
            ctx,
            initial_counter,
            input,
            output,
            length
        ) != 0) {
        return -1;
    }

    uint8_t counter[16];
    uint8_t keystream[16];

    memcpy(counter, initial_counter, 16);

    size_t offset = 0;

    while ((length - offset) >= 16U) {
        aes128_ttable_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            16
        );

        increment_counter_be(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_ttable_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            length - offset
        );
    }

    return 0;
}

int aes128_ctr_aesni_1way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (validate_parameters(
            ctx,
            initial_counter,
            input,
            output,
            length
        ) != 0) {
        return -1;
    }

    uint8_t counter[16];
    uint8_t keystream[16];

    memcpy(counter, initial_counter, 16);

    size_t offset = 0;

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            16
        );

        increment_counter_be(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            length - offset
        );
    }

    return 0;
}

int aes128_ctr_aesni_4way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (validate_parameters(
            ctx,
            initial_counter,
            input,
            output,
            length
        ) != 0) {
        return -1;
    }

    uint8_t counter[16];
    uint8_t counter_blocks[64];
    uint8_t keystream[64];

    memcpy(counter, initial_counter, 16);

    size_t offset = 0;

    while ((length - offset) >= 64U) {
        for (size_t lane = 0;
             lane < 4;
             ++lane) {
            memcpy(
                &counter_blocks[16U * lane],
                counter,
                16
            );

            increment_counter_be(counter);
        }

        aes128_aesni_encrypt4(
            ctx,
            counter_blocks,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            64
        );

        offset += 64U;
    }

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            16
        );

        increment_counter_be(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            length - offset
        );
    }

    return 0;
}

int aes128_ctr_aesni_8way_crypt(
    const aes128_aesni_ctx *ctx,
    const uint8_t initial_counter[16],
    const uint8_t *input,
    uint8_t *output,
    size_t length
)
{
    if (validate_parameters(
            ctx,
            initial_counter,
            input,
            output,
            length
        ) != 0) {
        return -1;
    }

    uint8_t counter[16];
    uint8_t counter_blocks[128];
    uint8_t keystream[128];

    memcpy(counter, initial_counter, 16);

    size_t offset = 0;

    while ((length - offset) >= 128U) {
        for (size_t lane = 0;
             lane < 8;
             ++lane) {
            memcpy(
                &counter_blocks[16U * lane],
                counter,
                16
            );

            increment_counter_be(counter);
        }

        aes128_aesni_encrypt8(
            ctx,
            counter_blocks,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            128
        );

        offset += 128U;
    }

    while ((length - offset) >= 16U) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            16
        );

        increment_counter_be(counter);
        offset += 16U;
    }

    if (offset < length) {
        aes128_aesni_encrypt_block(
            ctx,
            counter,
            keystream
        );

        xor_bytes(
            &input[offset],
            keystream,
            &output[offset],
            length - offset
        );
    }

    return 0;
}
