# 作业6：打包→旋转→累加的密文卷积旋转优化

## 1. 实验内容

- OpenFHE 1.5.1
- BFV-RNS
- 单输入单输出
- 输入：4×4
- 卷积核：3×3
- 步长：1
- 无填充
- 输出：2×2

输入矩阵：

```text
1   2   3   4
5   6   7   8
9  10  11  12
13 14  15  16
```

卷积核：

```text
1 2 3
4 5 6
7 8 9
```

正确输出：

```text
348 393
528 573
```

## 2. 文件说明

```text
src/encrypted_conv_assignment5.cpp
    作业5基线：8次非平凡旋转。

src/encrypted_conv_assignment6.cpp
    作业6优化：共享中间旋转，4次非平凡旋转。

scripts/build_and_run.sh
    配置、编译并运行两个版本。

scripts/benchmark.sh
    重复运行并计算平均求值时间。

output/benchmark_comparison.txt
    本次实际实验的性能对比结果。
```

## 3. 编译与运行

默认假设 OpenFHE 安装在：

```text
/mnt/workspace/fhe_assignment5/openfhe-install
```

执行：

```bash
cd 作业6_打包旋转累加代码包
chmod +x scripts/*.sh
./scripts/build_and_run.sh
```

若安装位置不同：

```bash
export OPENFHE_INSTALL_DIR=/你的/OpenFHE/安装目录
./scripts/build_and_run.sh
```

## 4. 重复测试

运行20次：

```bash
./scripts/benchmark.sh 20
```

## 5. 预期运算次数

| 指标 | 作业5 | 作业6 |
|---|---:|---:|
| 非平凡旋转 | 8 | 4 |
| 密文-明文乘法 | 9 | 9 |
| 密文加法 | 8 | 8 |
| 正确性 | PASSED | PASSED |

## 6. 本次实际实验数据

- 作业5平均求值时间：17.055 ms
- 作业6平均求值时间：12.952 ms
- 旋转次数降低：50.00%
- 求值时间降低：24.06%

## 7. 理论最小值说明

卷积需要9种输入偏移：

```text
{0,1,2,4,5,6,8,9,10}
```

在“单个输入密文、固定行优先打包、旋转产生新偏移、明文掩码乘法和密文加法不产生新偏移”的模型下，执行 r 次旋转最多组合出 2^r 种偏移，因此：

```text
2^r >= 9
r >= ceil(log2(9)) = 4
```

优化实现实际使用4次旋转，因此在上述实验模型下达到理论最小值。

注意：若允许复制打包、多个输入密文、离线预处理或稀疏卷积核，旋转次数下界可能改变。
