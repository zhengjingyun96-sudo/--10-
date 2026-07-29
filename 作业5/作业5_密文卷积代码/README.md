# 作业5：基于 OpenFHE 的 BFV-RNS 密文卷积

## 实验任务

- 单输入、单输出；
- 输入矩阵：4×4；
- 卷积核：3×3；
- 步长：1；
- 无填充；
- 使用同态加密完成密文卷积，并与明文卷积结果比较。

## 软件环境

- Linux 服务器；
- GCC 11.4.0；
- CMake；
- OpenFHE 1.5.1；
- BFV-RNS；
- C++17。

## 目录

```text
.
├── CMakeLists.txt
├── README.md
├── run.sh
├── src/
│   └── encrypted_conv.cpp
└── output/
    └── result.txt
```

## 编译与运行

默认假设 OpenFHE 安装于：

```text
/mnt/workspace/fhe_assignment5/openfhe-install
```

运行：

```bash
chmod +x run.sh
./run.sh
```

安装目录不同则执行：

```bash
OPENFHE_INSTALL=/your/openfhe-install ./run.sh
```

也可以手动编译：

```bash
export OpenFHE_DIR="$(dirname "$(find /mnt/workspace/fhe_assignment5/openfhe-install -name OpenFHEConfig.cmake | head -n 1)")"
export LD_LIBRARY_PATH="/mnt/workspace/fhe_assignment5/openfhe-install/lib:${LD_LIBRARY_PATH}"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DOpenFHE_DIR="$OpenFHE_DIR"
cmake --build build -j"$(nproc)"
./build/encrypted_conv
```

## 预期结果

```text
Plaintext convolution result:
     348     393
     528     573

Decrypted encrypted convolution result:
     348     393
     528     573

Non-trivial rotations : 8
Ciphertext-plaintext multiplications : 9
Ciphertext additions : 8
Verification: PASSED
```

## 说明

输入矩阵按行打包为一个密文。3×3 卷积核对应偏移集合：

```text
0, 1, 2, 4, 5, 6, 8, 9, 10
```

偏移 0 直接使用原密文，其余 8 个偏移各执行一次旋转，因此基线旋转次数为 8。该基线可用于作业6的旋转次数优化比较。
