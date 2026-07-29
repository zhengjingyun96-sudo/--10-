#include <immintrin.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(__GNUC__)
__attribute__((noinline, noclone, used))
#endif
void add_eight_u32_avx2(
    const uint32_t left[8],
    const uint32_t right[8],
    uint32_t output[8]
)
{
    const __m256i a =
        _mm256_loadu_si256(
            (const __m256i *)(const void *)left
        );

    const __m256i b =
        _mm256_loadu_si256(
            (const __m256i *)(const void *)right
        );

    const __m256i sum =
        _mm256_add_epi32(a, b);

    _mm256_storeu_si256(
        (__m256i *)(void *)output,
        sum
    );
}

int main(int argc, char *argv[])
{
    (void)argv;

    const uint32_t seed =
        (uint32_t)argc;

    uint32_t left[8];
    uint32_t right[8];
    uint32_t output[8] = {0};

    for (size_t i = 0; i < 8U; ++i) {
        left[i] =
            seed + (uint32_t)i;

        right[i] =
            (uint32_t)(2U * i + 1U);
    }

    add_eight_u32_avx2(
        left,
        right,
        output
    );

    for (size_t i = 0; i < 8U; ++i) {
        const uint32_t expected =
            left[i] + right[i];

        if (output[i] != expected) {
            fprintf(
                stderr,
                "[FAIL] AVX2 lane %zu: expected %u, got %u\n",
                i,
                expected,
                output[i]
            );

            return 1;
        }
    }

    puts("[PASS] AVX2 runtime add probe passed.");
    return 0;
}
