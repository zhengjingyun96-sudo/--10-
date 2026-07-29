#include "openfhe.h"

#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace lbcrypto;

namespace {

constexpr int kInputHeight = 4;
constexpr int kInputWidth = 4;
constexpr int kKernelHeight = 3;
constexpr int kKernelWidth = 3;
constexpr int kOutputHeight = kInputHeight - kKernelHeight + 1;
constexpr int kOutputWidth = kInputWidth - kKernelWidth + 1;
constexpr std::size_t kPackedLength = 16;

std::vector<int64_t> PlainConvolution(
    const std::vector<int64_t>& input,
    const std::vector<int64_t>& kernel) {

    std::vector<int64_t> output(kOutputHeight * kOutputWidth, 0);

    for (int outRow = 0; outRow < kOutputHeight; ++outRow) {
        for (int outCol = 0; outCol < kOutputWidth; ++outCol) {
            int64_t sum = 0;

            for (int kernelRow = 0; kernelRow < kKernelHeight; ++kernelRow) {
                for (int kernelCol = 0; kernelCol < kKernelWidth; ++kernelCol) {
                    const int inputRow = outRow + kernelRow;
                    const int inputCol = outCol + kernelCol;

                    sum += input[inputRow * kInputWidth + inputCol]
                         * kernel[kernelRow * kKernelWidth + kernelCol];
                }
            }

            output[outRow * kOutputWidth + outCol] = sum;
        }
    }

    return output;
}

void PrintMatrix(
    const std::string& title,
    const std::vector<int64_t>& matrix,
    int rows,
    int cols) {

    std::cout << title << '\n';

    for (int row = 0; row < rows; ++row) {
        for (int col = 0; col < cols; ++col) {
            std::cout << std::setw(8) << matrix[row * cols + col];
        }
        std::cout << '\n';
    }

    std::cout << '\n';
}

// 对第 kernelCol 列，列累加后还会整体左旋 kernelCol。
// 因此先把权重掩码向右预补偿 kernelCol 个槽位，
// 使旋转后的有效结果落回槽位 0、1、4、5。
Plaintext CreateShiftedKernelMask(
    const CryptoContext<DCRTPoly>& cryptoContext,
    int64_t weight,
    int kernelCol) {

    std::vector<int64_t> mask(kPackedLength, 0);
    const std::vector<int> outputSlots = {0, 1, 4, 5};

    for (const int slot : outputSlots) {
        mask[slot + kernelCol] = weight;
    }

    return cryptoContext->MakePackedPlaintext(mask);
}

}  // namespace

int main() {
    try {
        const std::vector<int64_t> input = {
             1,  2,  3,  4,
             5,  6,  7,  8,
             9, 10, 11, 12,
            13, 14, 15, 16
        };

        const std::vector<int64_t> kernel = {
            1, 2, 3,
            4, 5, 6,
            7, 8, 9
        };

        const std::vector<int64_t> plaintextResult =
            PlainConvolution(input, kernel);

        CCParams<CryptoContextBFVRNS> parameters;
        parameters.SetPlaintextModulus(65537);
        parameters.SetMultiplicativeDepth(1);

        CryptoContext<DCRTPoly> cryptoContext =
            GenCryptoContext(parameters);

        cryptoContext->Enable(PKE);
        cryptoContext->Enable(KEYSWITCH);
        cryptoContext->Enable(LEVELEDSHE);

        std::cout << "BFV-RNS context generated.\n";
        std::cout << "Ring dimension: "
                  << cryptoContext->GetRingDimension()
                  << "\n\n";

        KeyPair<DCRTPoly> keyPair = cryptoContext->KeyGen();

        if (!keyPair.good()) {
            throw std::runtime_error("Key generation failed.");
        }

        // 作业6只需要4种旋转密钥：
        // 4、8用于行方向共享；1、2用于列分组结果对齐。
        const std::vector<int32_t> rotationIndices = {
            1, 2, 4, 8
        };

        cryptoContext->EvalRotateKeyGen(
            keyPair.secretKey,
            rotationIndices);

        Plaintext packedInput =
            cryptoContext->MakePackedPlaintext(input);

        const auto encryptionStart =
            std::chrono::high_resolution_clock::now();

        Ciphertext<DCRTPoly> encryptedInput =
            cryptoContext->Encrypt(
                keyPair.publicKey,
                packedInput);

        const auto encryptionEnd =
            std::chrono::high_resolution_clock::now();

        std::size_t rotationCount = 0;
        std::size_t plaintextMultCount = 0;
        std::size_t ciphertextAddCount = 0;

        const auto evaluationStart =
            std::chrono::high_resolution_clock::now();

        // 第一步：共享行方向旋转结果。
        // rowShifted[0] = Rot(X, 0)
        // rowShifted[1] = Rot(X, 4)
        // rowShifted[2] = Rot(X, 8)
        std::vector<Ciphertext<DCRTPoly>> rowShifted(3);

        rowShifted[0] = encryptedInput;

        rowShifted[1] =
            cryptoContext->EvalRotate(
                encryptedInput,
                4);
        ++rotationCount;

        rowShifted[2] =
            cryptoContext->EvalRotate(
                encryptedInput,
                8);
        ++rotationCount;

        Ciphertext<DCRTPoly> encryptedResult;
        bool resultInitialized = false;

        // 第二步：按卷积核列分组。
        for (int kernelCol = 0; kernelCol < kKernelWidth; ++kernelCol) {
            Ciphertext<DCRTPoly> columnAccumulator;
            bool columnInitialized = false;

            for (int kernelRow = 0; kernelRow < kKernelHeight; ++kernelRow) {
                const int kernelIndex =
                    kernelRow * kKernelWidth + kernelCol;

                const int64_t weight = kernel[kernelIndex];

                Plaintext shiftedMask =
                    CreateShiftedKernelMask(
                        cryptoContext,
                        weight,
                        kernelCol);

                Ciphertext<DCRTPoly> weightedTerm =
                    cryptoContext->EvalMult(
                        rowShifted[kernelRow],
                        shiftedMask);

                ++plaintextMultCount;

                if (!columnInitialized) {
                    columnAccumulator = weightedTerm;
                    columnInitialized = true;
                } else {
                    columnAccumulator =
                        cryptoContext->EvalAdd(
                            columnAccumulator,
                            weightedTerm);
                    ++ciphertextAddCount;
                }
            }

            // 第0列不旋转，第1、2列分别左旋1、2位。
            if (kernelCol != 0) {
                columnAccumulator =
                    cryptoContext->EvalRotate(
                        columnAccumulator,
                        kernelCol);
                ++rotationCount;
            }

            if (!resultInitialized) {
                encryptedResult = columnAccumulator;
                resultInitialized = true;
            } else {
                encryptedResult =
                    cryptoContext->EvalAdd(
                        encryptedResult,
                        columnAccumulator);
                ++ciphertextAddCount;
            }
        }

        const auto evaluationEnd =
            std::chrono::high_resolution_clock::now();

        Plaintext decryptedPlaintext;

        const auto decryptionStart =
            std::chrono::high_resolution_clock::now();

        cryptoContext->Decrypt(
            keyPair.secretKey,
            encryptedResult,
            &decryptedPlaintext);

        const auto decryptionEnd =
            std::chrono::high_resolution_clock::now();

        decryptedPlaintext->SetLength(input.size());
        const std::vector<int64_t> packedResult =
            decryptedPlaintext->GetPackedValue();

        if (packedResult.size() < 6) {
            throw std::runtime_error(
                "The decrypted packed vector is too short.");
        }

        const std::vector<int64_t> encryptedConvResult = {
            packedResult[0],
            packedResult[1],
            packedResult[4],
            packedResult[5]
        };

        bool correct = true;

        for (std::size_t i = 0; i < plaintextResult.size(); ++i) {
            if (plaintextResult[i] != encryptedConvResult[i]) {
                correct = false;
                std::cerr
                    << "Mismatch at output index "
                    << i
                    << ": plaintext="
                    << plaintextResult[i]
                    << ", encrypted="
                    << encryptedConvResult[i]
                    << '\n';
            }
        }

        const double encryptionTimeMs =
            std::chrono::duration<double, std::milli>(
                encryptionEnd - encryptionStart).count();

        const double evaluationTimeMs =
            std::chrono::duration<double, std::milli>(
                evaluationEnd - evaluationStart).count();

        const double decryptionTimeMs =
            std::chrono::duration<double, std::milli>(
                decryptionEnd - decryptionStart).count();

        PrintMatrix("Input matrix X:", input, 4, 4);
        PrintMatrix("Kernel K:", kernel, 3, 3);
        PrintMatrix(
            "Plaintext convolution result:",
            plaintextResult,
            2,
            2);
        PrintMatrix(
            "Decrypted encrypted convolution result:",
            encryptedConvResult,
            2,
            2);

        std::cout << "Operation statistics\n";
        std::cout << "--------------------\n";
        std::cout << "Non-trivial rotations : "
                  << rotationCount << '\n';
        std::cout << "Ciphertext-plaintext multiplications : "
                  << plaintextMultCount << '\n';
        std::cout << "Ciphertext additions : "
                  << ciphertextAddCount << '\n';

        std::cout << std::fixed << std::setprecision(3);
        std::cout << "Encryption time       : "
                  << encryptionTimeMs << " ms\n";
        std::cout << "Evaluation time       : "
                  << evaluationTimeMs << " ms\n";
        std::cout << "Decryption time       : "
                  << decryptionTimeMs << " ms\n";

        std::cout << "\nVerification: "
                  << (correct ? "PASSED" : "FAILED")
                  << '\n';

        return correct ? 0 : 1;
    } catch (const std::exception& exception) {
        std::cerr
            << "Fatal error: "
            << exception.what()
            << '\n';
        return 1;
    }
}
