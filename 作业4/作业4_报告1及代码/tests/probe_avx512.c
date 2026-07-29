#include <immintrin.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(__GNUC__)
__attribute__((noinline, noclone, used))
#endif
void add_sixteen_u32_avx512(
    const uint32_t left[16],
    const uint32_t right[16],
    uint32_t output[16]
)
{
    const __m512i a =
        _mm512_loadu_si512(
            (const void *)left
        );

    const __m512i b =
        _mm512_loadu_si512(
            (const void *)right
        );

    const __m512i sum =
        _mm512_add_epi32(a, b);

    _mm512_storeu_si512(
        (void *)output,
        sum
    );
}

int main(int argc, char *argv[])
{
    (void)argv;

    const uint32_t seed =
        (uint32_t)argc;

    uint32_t left[16];
    uint32_t right[16];
    uint32_t output[16] = {0};

    for (size_t i = 0; i < 16U; ++i) {
        left[i] =
            seed + (uint32_t)i;

        right[i] =
            (uint32_t)(3U * i + 1U);
    }

    add_sixteen_u32_avx512(
        left,
        right,
        output
    );

    for (size_t i = 0; i < 16U; ++i) {
        const uint32_t expected =
            left[i] + right[i];

        if (output[i] != expected) {
            fprintf(
                stderr,
                "[FAIL] AVX512 lane %zu: expected %u, got %u\n",
                i,
                expected,
                output[i]
            );

            return 1;
        }
    }

    puts("[PASS] AVX512 runtime add probe passed.");
    return 0;
}
