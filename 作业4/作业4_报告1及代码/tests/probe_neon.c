#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void add_four_u32(
    const uint32_t left[4],
    const uint32_t right[4],
    uint32_t output[4]
)
{
    const uint32x4_t a =
        vld1q_u32(left);

    const uint32x4_t b =
        vld1q_u32(right);

    const uint32x4_t sum =
        vaddq_u32(a, b);

    vst1q_u32(output, sum);
}

int main(int argc, char *argv[])
{
    (void)argv;
    /*
     * argc 是运行时值，防止编译器将向量加法提前折叠。
     */
    const uint32_t seed =
        (uint32_t)argc;

    uint32_t left[4] = {
        seed,
        seed + 1U,
        seed + 2U,
        seed + 3U
    };

    uint32_t right[4] = {
        2U,
        3U,
        4U,
        5U
    };

    uint32_t output[4] = {0};

    add_four_u32(
        left,
        right,
        output
    );

    const uint32_t expected[4] = {
        seed + 2U,
        seed + 4U,
        seed + 6U,
        seed + 8U
    };

    for (size_t i = 0; i < 4U; ++i) {
        if (output[i] != expected[i]) {
            fprintf(
                stderr,
                "[FAIL] lane %zu: expected %u, got %u\n",
                i,
                expected[i],
                output[i]
            );

            return 1;
        }
    }

    puts("[PASS] ARM64 NEON runtime add probe passed.");
    return 0;
}
