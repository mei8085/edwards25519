# 有限域元素宽整数乘法折叠与归约分析报告

**分析对象**：`filippo.io/edwards25519`（工作区 `/srv/fb2/mei8085/0760-edwards25519-8-0ecee7e2`，分支 `task/760`，HEAD `b182a65 all: merge v1.1.1 security fix`）
**核心代码**：`field/fe.go`、`field/fe_generic.go`、`field/fe_amd64.s`、`field/fe_amd64.go`、`field/fe_amd64_noasm.go`、`field/fe_extra.go`、`field/_asm/fe_amd64_asm.go`
**分析日期**：2026-12-03　**工具链**：go1.24.13 linux/amd64（内核 x86_64）

> 版本勘定：工作区中的 Go 源码与上游模块缓存中的 `filippo.io/edwards25519@v1.2.0` **逐文件一致**（`extra.go`、`scalar.go`、`field/fe.go`、`field/fe_generic.go`、`field/fe_amd64.s` 等 `diff -q` 均无差异），仅多出 git 仓库内携带、不进入模块 zip 的 `field/_asm/`（avo 汇编生成器）与 `pull.sh`。HEAD 提交信息表明该快照以 **v1.1.1 安全修复**（[CVE-2026-26958](https://nvd.nist.gov/vuln/detail/cve-2026-26958)，`MultiScalarMult` 接收器非单位元导致错误结果/未定义行为，v1.1.1 修复）为基线，并包含 v1.2.0 的后续重构（`Bytes()` 打包改写、`isReduced` 常量时间化、通用乘法助手重命名、移除 `fe_arm64.s`）。本报告分析的是这一实际代码树。

---

## 0. 结论摘要

1. **表示与字长是刻意解耦的**。`field.Element` 固定使用 5 个 `uint64`  limbs、按 2⁵¹ 基数展开（`field/fe.go:23-33`）。Go 的 `uint64` 在所有平台上都是精确 64 位，因此整套 111/107/60/56 位的中间值边界证明与平台机器字长无关；平台差异只体现在**执行哪个后端**（amd64 手写汇编 vs 纯 Go 通用路径），而不是表示本身。
2. **乘法把"列乘法 + 模 p 折叠 + 两级进位链"融合在一次直线路径中**。高 5 列中所有权重 ≥2²⁵⁵ 的项按恒等式 `2²⁵⁵ ≡ 19 (mod p)` 当场乘以 19 折叠进低 5 个系数（`field/fe_generic.go:69-134`）。最坏输入（所有 limb = 2⁵²−1）下五个宽系数实测位长为 **111/110/110/109/107**，与代码注释中的证明（r0<2¹¹¹、r4<2¹⁰⁷）精确吻合；`shiftRightBy51` 的 `(hi<<13)|(lo>>51)` 表达式要求输入 ≤115 位，实测在 115 位仍正确、116 位开始丢位，而实际最大 111 位留有 4 位余量。
3. **归约边界是一条"算术化的条件减法"，全程无分支**。`reduce()` 用进位链算出 `c = ⌊(V+19)/2²⁵⁵⌋ ∈ {0,1}`，再以 `v.l0 += 19*c` 和对最高 limb 的 51 位掩码完成 `V → V − c·(2²⁵⁵−19)`（`field/fe.go:54-84`）。`Select/Swap/mask64Bits` 同样是掩码算术；`Equal` 走 `crypto/subtle.ConstantTimeCompare`。通用 Go 与 amd64 汇编两条路径都不含任何数据相关分支（`.s` 中没有一条跳转指令）。
4. **平台字长变化通过构建标签切换后端，且有强差分测试兜底**。`fe_amd64.s`/`fe_amd64.go` 靠文件名 `_amd64` 后缀 + `//go:build !purego` 仅在 amd64 生效；`fe_amd64_noasm.go` 的 `//go:build !amd64 || purego` 把所有其他架构与 `-tags purego` 导向同一套 `feMulGeneric/feSquareGeneric`。实测 `GOARCH=386`（32 位字长，`bits.Mul64` 走 32 位半字分解）完整字段测试通过（19.8s），`GOARCH=arm64/riscv64` 交叉编译通过；`TestFeMul/TestFeSquare` 用 `testing/quick` 以约 10 万级迭代逐字段比对汇编与通用实现。
5. **发现一个真实的边界不变量缺口（潜伏、当前 API 不可达）**：`Subtract` 的偏置常数 `0xFFFFFFFFFFFDA = 2⁵²−38`、`0xFFFFFFFFFFFFE = 2⁵²−2`（`field/fe.go:100-104`）是按"输入 limb 处于操作流水线实际维持的更紧包络"标定的；当输入落在**标称不变量 `limb < 2⁵²` 的精确极值角**（如五个 limb 全为 2⁵²−1 时取负，或 `a.l_i=0, b.l_i=2⁵²−1`），裸 `uint64` 减法发生下溢回绕，产生幻影进位 `2⁶⁴ = 2¹³·2⁵¹`，后续 `carryPropagate/reduce` 忠实传播并按 ×19 折叠，最终结果不再满足模 p 同余。该现象在 amd64 汇编之外的纯 Go 路径、`-tags purego` 与 `GOARCH=386` 下**逐字节相同**；独立 Python 位级仿真与 Go 探针互相印证（20 万组扫描中，399 个发生回绕的用例全部出错）。由于公开 API 的所有 `Element` 都源自 32 字节解码（limb 被掩码到 51 位）或库内运算输出（实际包络约 2⁵¹+O(2¹⁰)），该角点无法经公开接口到达，故不是现行可利用漏洞；但它说明文档承诺的 `<2⁵²` 是**必要非充分**条件，`Subtract` 路径还隐式依赖更紧的中间值不变量。
6. **同一类"隐式前置不变量"主题正是本快照安全修复的核心**：CVE-2026-26958 的修复是在 `MultiScalarMult` 开头强制 `v.Set(NewIdentityPoint())`（`extra.go:273`；v1.1.0 无此复位），即接收器状态这一跨层不变量未被类型系统强制。字段层的 limb 包络不变量与之同构——都是"正确性依赖未在类型/编译期表达的中间值约束"。

---

## 1. 代码地图与数据流

```
32 字节编码 ──SetBytes──▶ Element{l0..l4 uint64, 各 <2^51}
                                  │
        Add/Subtract/Negate ──▶ carryPropagate（单遍进位 + 顶位 ×19 折叠）
                                  │
        Multiply/Square ──▶ feMul/feSquare
                  ├─ amd64 + !purego: field/fe_amd64.s（avo 生成，MULQ/ADCQ）
                  └─ 其他一切: field/fe_generic.go（bits.Mul64/Add64）
                                  │ 输出 limb < 2^52（惰性冗余表示，非规范）
                                  ▼
              Bytes() ──▶ t.reduce()（无分支条件减 p）──▶ 4×uint64 打包 ──▶ 32 字节规范编码
                                  │
              Equal/IsNegative ──▶ Bytes + subtle.ConstantTimeCompare / 首字节位
```

| 文件 | 职责 | 与本报告主题的关系 |
|---|---|---|
| `field/fe.go` | `Element` 定义、`SetBytes/Bytes/reduce`、`Add/Subtract/Negate`、`Select/Swap/Equal`、`Multiply/Square` 分派、`Mult32` | 字长假设、归约边界、常量时间原语 |
| `field/fe_generic.go` | 可移植乘法/平方/进位链（纯 Go + `math/bits`） | 宽乘法折叠、溢出证明、不变量 |
| `field/fe_amd64.s` | amd64 汇编 `feMul/feSquare`（与通用实现同构） | 固定 64 位字长的直接证据、常量时间调度 |
| `field/fe_amd64.go` | 汇编函数声明（`//go:build !purego`，`//go:noescape`） | 后端选择 |
| `field/fe_amd64_noasm.go` | `!amd64 \|\| purego` 时把 `feMul/feSquare` 映射到通用实现 | 平台字长适配 |
| `field/fe_extra.go` | `SetWideBytes`（64 字节宽输入折叠） | 更宽中间值的归约 |
| `field/_asm/fe_amd64_asm.go` | avo 汇编生成器（`go generate` 源） | 汇编与通用公式的一一对应 |
| `field/fe_test.go`、`field/fe_alias_test.go` | 边界向量、quick 差分、别名测试 | 不变量的验证体系 |
| `scalar.go`、`scalar_fiat.go` | 标量（Fiat 生成的 4×uint64 Montgomery）、`isReduced` 常量时间借位链 | 同一字长/常量时间主题在标量层的对照 |
| `extra.go` | `MultiScalarMult`（CVE-2026-26958 修复点） | 跨层接收器不变量 |

---

## 2. 表示：为什么是 5 个 51 位 uint64

`field/fe.go:23-33`：

```go
// An element t represents the integer
//     t.l0 + t.l1*2^51 + t.l2*2^102 + t.l3*2^153 + t.l4*2^204
//
// Between operations, all limbs are expected to be lower than 2^52.
type Element struct {
	l0 uint64
	l1 uint64
	l2 uint64
	l3 uint64
	l4 uint64
}

const maskLow51Bits uint64 = (1 << 51) - 1   // fe.go:35
```

设计要点：

- **模数 p = 2²⁵⁵ − 19**，而 5×51 = 255，于是最高 limb `l4` 的第 51 位恰好落在 `2²⁵⁵` 边界上；归约恒等式 `2²⁵⁵ ≡ 19 (mod p)` 把"越过 255 位的进位"变成一次 ×19 的低位回加。
- **51 位 radix 给每个 64 位 limb 留下 13 位"wiggle room"**（64−51=13）。中间系数可以宽达 111 位（见 §3），进位最多 60 位仍在 `uint64` 内；每次进位后 limb 允许到 2⁵²（比基数高 1 位），从而把"完全规范化"推迟到 `Bytes()`。这是一种**惰性进位（lazy carry）**表示：运算之间只维护"limb < 2⁵²"的弱不变量，而不是每个 limb 都 < 2⁵¹。
- ** limbs 类型是显式 `uint64` 而非原生 `uint`**。这是全报告最关键的字长决策：Go 规范保证 `uint64` 恒为 64 位，与 `GOARCH` 无关；所有位界证明都以"位"为单位书写，因此不会因 32 位平台而改变。生产代码中唯一使用 `bits.UintSize` 的地方是测试辅助 `fromBig/toBig`（`field/fe_test.go:245,270-279`），仅用于把 `math/big.Word` 拆成字节，不参与密码学运算。

`SetBytes`（`field/fe.go:194-217`）展示了解码时如何用非对齐 64 位读取 + 移位 + 51 位掩码把 32 字节装入五个 limb，并刻意在 `x[24:32] >> 12` 处停止以避免越界读（`fe.go:211-214` 注释）。解码后所有 limb 严格 < 2⁵¹；最高位（第 255 位）按 RFC 7748 惯例被忽略，非规范值 `[2²⁵⁵−19, 2²⁵⁵−1]` 也被接受，规范化延迟到 `Bytes()`。

---

## 3. 宽整数乘法：溢出、折叠与两级归约

### 3.1 128 位乘积与带进位累加

`field/fe_generic.go:9-49` 定义了显式 128 位对和基于 `math/bits` 的原语：

```go
type uint128 struct{ lo, hi uint64 }

func mul(a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)          // 精确的 128 位乘积
	return uint128{lo, hi}
}

func addMul(v uint128, a, b uint64) uint128 {
	hi, lo := bits.Mul64(a, b)
	lo, c := bits.Add64(lo, v.lo, 0)    // 带进位加法，不静默回绕
	hi, _ = bits.Add64(hi, v.hi, c)
	return uint128{lo, hi}
}

func mul19(v uint64) uint64 { return v + (v + v<<3)<<1 }          // = 19v
func addMul19(v, a, b) { ... bits.Mul64(mul19(a), b) ... }        // 注释：a,b ≤ 52 位
func addMul38(v, a, b) { ... bits.Mul64(mul19(a), b*2) ... }      // = v + 38ab
```

溢出安全的三个层次：

1. **乘积不溢出**：`bits.Mul64` 返回 `(hi, lo)` 完整 128 位结果，不存在 `uint64` 乘法回绕。在 amd64 上编译器把它内联为 `MULQ`（汇编中直接可见，`field/fe_amd64.s:14` 等）；在 32 位平台上，Go 1.24 的 `math/bits.Mul64` 通用体用 32 位半字分解实现（`$GOROOT/src/math/bits/bits.go:470-484`：`x0=x&mask32; x1=x>>32; ...`），是一条无分支、数据无关的固定序列。
2. **累加不丢进位**：`addMul/addMul19/addMul38` 用 `bits.Add64` 显式传播 carry 到 `hi` 字；汇编对应物是 `ADDQ AX, DI; ADCQ DX, SI`（如 `fe_amd64.s:23-24`），`ADCQ` 把进位链接进高 64 位。
3. **宽系数本身有界**：见 §3.3 的实测与证明。

`mul19` 的强度削减 `v + (v + v<<3)<<1` 在其所有调用点都不会溢出 `uint64`：乘法折叠路径中入参 limb ≤2⁵²（`addMul19` 的前置条件注释，`fe_generic.go:35`），19·2⁵² < 2⁵⁶.25；进位折叠点入参 ≤2¹³（`carryPropagate`）或更小。

### 3.2 列乘法与"边乘边折叠"

普通五位 limb 列乘法产生 9 个列系数 r0..r8（权重 2^(51k)）。代码利用 `2²⁵⁵ = p + 19` 把所有 k≥5 的列按 `r_k·2^(51k) = 19·r_k·2^(51(k−5)) + r_k·p·…` 折叠，于是**不计算 r5..r8**，而是把它们的贡献当场 ×19 并入 r0..r4。`fe_generic.go:69-99` 的 ASCII 图给出了映射，公式在 `fe_generic.go:101-134`：

```
r0 = a0b0 + 19(a1b4 + a2b3 + a3b2 + a4b1)
r1 = a0b1 + a1b0 + 19(a2b4 + a3b3 + a4b2)
r2 = a0b2 + a1b1 + a2b0 + 19(a3b4 + a4b3)
r3 = a0b3 + a1b2 + a2b1 + a3b0 + 19 a4b4
r4 = a0b4 + a1b3 + a2b2 + a3b1 + a4b0
```

注意折叠是**模 p 意义下的精确恒等替换**（每次 ×19 替换都等价于减去若干个 p），所以最终结果与"先算完整 255+ 位乘积再取模"同余；这也是为什么后续只需进位整理而不必做除法。

平方利用对称性合并同类项，把 `19·2·(li·lj)` 写成 `addMul38`（38 = 2×19），把 `2·li·lj` 写成 `mul(li*2, lj)`（`fe_generic.go:215-238`）。汇编 `feSquare` 逐行对应（`fe_amd64.s:243-347`，例如 `SHLQ $0x01, AX` 后 `MULQ` 对应 `2*l0*l1`，`LEAQ ...; SHLQ $0x01` 对应 38 倍）。

### 3.3 溢出边界证明与独立实测

`fe_generic.go:145-161` 给出最坏情况界（输入 limb 上界 2⁵²）：

```
r0 < 2⁵²·2⁵² + 19·(4·2⁵²·2⁵²) = (1+76)·2¹⁰⁴ < 2⁷·2¹⁰⁴ = 2¹¹¹
r4 < 5·2¹⁰⁴ < 2¹⁰⁷
```

由此：`c0..c3 = r_i >> 51` ≤ 60 位，可放入 `uint64`；`c4` ≤ 56 位，`19·c4` < 19·2⁵⁶ < 2⁶¹，仍在 `uint64`。

`shiftRightBy51`（`fe_generic.go:51-54`）的实现是：

```go
// shiftRightBy51 returns a >> 51. a is assumed to be at most 115 bits.
func shiftRightBy51(a uint128) uint64 {
	return (a.hi << (64 - 51)) | (a.lo >> 51)
}
```

115 = 64 + 51 正是 `a.hi << 13` 不丢失位的极限（`a.hi` 最多 51 位）。我用位级仿真对**所有 limb = 2⁵²−1** 的最坏输入复算整条列累加，实测：

| 宽系数 | 实测位长 | 注释上界 | 进位 `>>51` 位长 |
|---|---|---|---|
| r0 | **111** | <2¹¹¹ | c0 = 60 |
| r1 | 110 | — | c1 ≤ 59 |
| r2 | 110 | — | c2 ≤ 59 |
| r3 | 109 | — | c3 ≤ 58 |
| r4 | **107** | <2¹⁰⁷ | c4 = 56；`19·c4` = 60 位（证明上界 <61） |

并直接验证 `shiftRightBy51` 表达式对 111/115 位输入与精确 `>>51` 相等，对 116 位输入开始不一致（`hi<<13` 溢出 64 位）。实际系数距该极限还有 4 位余量——**字长不变量（64 位寄存器 + 115 位前置条件）与中间值界（≤111 位）之间的裕度是显式证明出来的，不是巧合**。

### 3.4 两级进位链与 Element 不变量的恢复

宽系数不能直接当 `Element`（每个 r_i 是 107–111 位的 128 位数）。`feMulGeneric` 做两遍整理（`fe_generic.go:163-183`）：

```go
c0 := shiftRightBy51(r0); ... c4 := shiftRightBy51(r4)

rr0 := r0.lo&maskLow51Bits + mul19(c4)   // 顶列进位按 2^255≡19 折回 l0
rr1 := r1.lo&maskLow51Bits + c0
...
rr4 := r4.lo&maskLow51Bits + c3

v.l0 = rr0&maskLow51Bits + mul19(rr4>>51) // 第二遍：小进位链
v.l1 = rr1&maskLow51Bits + rr0>>51
...
v.l4 = rr4&maskLow51Bits + rr3>>51
```

第一遍把 128 位系数压成 64 位 `rr_i`（低位 51 位 + 来自下一列的 60 位以内进位）；第二遍是一条 5 段进位链，把每个 `rr_i` 的 `>>51` 进位传给上一段，最高段残余再 ×19 折回 `l0`。输出每 limb < 2⁵²，满足 `Element` 的操作间不变量。

汇编以完全相同的结构实现两遍链（`fe_amd64.s:182-222`）：

- 掩码立即数 `MOVQ $0x0007ffffffffffff, AX` = 2⁵¹−1（`fe_amd64.s:183`）；
- `SHLQ $0x0d, DI, SI`（13 = 64−51）等价于 `shiftRightBy51` 的 `hi<<13`（`fe_amd64.s:184-188`）；
- `IMUL3Q $0x13, R14, R14`（0x13 = 19）对应 `mul19(c4)`（`fe_amd64.s:190,213`）；
- 第二遍用 `SHRQ $0x33`（0x33 = 51）取进位（`fe_amd64.s:203-211`）；
- 最后 `MOVQ DI,(AX)` 等 5 个 64 位存储写出（`fe_amd64.s:225-230`），且**所有结果寄存器在全部计算完成后才写内存**，因此 `out` 与 `a/b` 任意别名都安全（与 `fe_alias_test.go` 的别名矩阵对应）。

### 3.5 验证体系：差分测试与边界向量

- `TestFeMul`（`field/fe_test.go:512-534`）/`TestFeSquare`（`:492-510`）对 `testing/quick` 生成的同一输入分别跑 `feMulGeneric` 与 `feMul`（amd64 上即汇编），要求五个 limb 逐字段相等且 `isInBounds`（每 limb `bits.Len64 ≤ 52`，`fe_test.go:98-104`）。`quickCheckConfig(1024)` 在非 `-short` 下把迭代规模放大 1024 倍（默认 100 × 1024 ≈ 10 万组/测试）。
- 生成器刻意加权边界值：`weirdLimbs51` 含 `2⁵¹−20、2⁵¹−19、2⁵¹−1`、`0x555…` 等；`weirdLimbs52` 额外含 `2⁵¹、2⁵¹+1、2⁵²−19、2⁵²−1`（`fe_test.go:47-77`）。注意 `generateWeirdFieldElement` 把 **52 位极值只分配给 `l0`**，而 `l1..l4` 取 51 位集合（`fe_test.go:79-87`）——这与 §6 发现的"高 limb 极值角未被覆盖"互为注脚。
- `TestMul64to128`（`fe_test.go:128-153`）固定校验 `bits.Mul64` 级别的宽乘与累加；`TestMult32` 用 100 次连乘对比 `Multiply`；`TestAliasing`（`fe_alias_test.go:87-140`）覆盖 `v.Multiply(v,v)`、`v.Invert(v)` 等全部别名组合。
- 我另外用 `math/big` 作预言机做了 2000 组随机 + 极值的 `feMulGeneric/feSquareGeneric` 差分：经 `Bytes()` 规范化后全部等于 `A·B mod p`；全 52 位最大值乘法的惰性输出恰为规范结果 + 一个 p（商为 1），再经 `reduce()` 正确消去（见 §5）。

---

## 4. 归约边界：`carryPropagate` 与无分支 `reduce()`

### 4.1 单遍进位传播

`field/fe_generic.go:261-272`（被 `Add`、`Subtract`、`SetWideBytes`、`reduce` 调用）：

```go
func (v *Element) carryPropagate() *Element {
	// (l4>>51) is at most 64 - 51 = 13 bits, so (l4>>51)*19 is at most 18 bits, and
	// the final l0 will be at most 52 bits. Similarly for the rest.
	l0 := v.l0
	v.l0 = v.l0&maskLow51Bits + mul19(v.l4>>51)
	v.l4 = v.l4&maskLow51Bits + v.l3>>51
	v.l3 = v.l3&maskLow51Bits + v.l2>>51
	v.l2 = v.l2&maskLow51Bits + v.l1>>51
	v.l1 = v.l1&maskLow51Bits + l0>>51
	return v
}
```

它在数学上等价于"先从**原始**五 limb 并行取出 c0..c4，再 `o_i = (l_i & M) + c_{i-1}`"（v1.1.0 的 `carryPropagateGeneric` 正是那种写法，见模块缓存 `edwards25519@v1.1.0/field/fe_generic.go`；v1.2.0 重写为保存旧 `l0` 的顺序链，表达式逐项相同——我比对了两版 diff）。顶进位 `c4 = l4>>51` 按恒等式 ×19 折回 `l0`；其余进位上移一段。由于输入即便为完整 `uint64`，`c4 ≤ 2¹³−1`，`19·c4 < 2^18`，输出 limb 上界 < 2⁵¹ + 2¹⁸ 量级，满足 <2⁵²。**该函数对任意 uint64 limb 输入都是溢出安全的**（所有中间和 < 2⁶⁴）。

`Add`（`fe.go:87-94`）只是五 limb 直接相加后调用它；v1.1.0 曾注释"此处调用通用实现比汇编更快，因为函数体太简单，编译器能内联优化"，v1.2.0 统一改名 `carryPropagate`。

### 4.2 `reduce()`：把冗余表示变成规范 `[0,p)`

`Bytes()` 在打包前对副本调用 `t.reduce()`（`fe.go:227-229`）。`reduce`（`fe.go:54-84`）分三步：

1. **再做一次 `carryPropagate()`**，把运算输出的惰性 limb 整理到弱包络；注释给出此时整数界 `V < 2²⁵⁵ + 2¹³·19`（`fe.go:57-58`）。
2. **无分支比较并计算进位 c**（`fe.go:62-66`）：

   ```go
   c := (v.l0 + 19) >> 51
   c = (v.l1 + c) >> 51
   c = (v.l2 + c) >> 51
   c = (v.l3 + c) >> 51
   c = (v.l4 + c) >> 51
   ```

   这正是"给五 limb 数 V 的最低位加 19，然后沿基数 2⁵¹ 逐段进位"的最终顶进位，即 `c = ⌊(V+19)/2²⁵⁵⌋`。在上述界内 `V+19 < 2²⁵⁶`，故 **c ∈ {0,1}**；`c=1` 当且仅当 `V ≥ 2²⁵⁵−19 = p`（注释 `fe.go:60-61`）。
3. **算术化条件减 p**（`fe.go:70-81`）：

   ```go
   v.l0 += 19 * c                 // c=1 时加回 p 中的 −19 部分
   v.l1 += v.l0 >> 51; v.l0 &= maskLow51Bits
   ... 逐段进位 ...
   v.l4 += v.l3 >> 51; v.l3 &= maskLow51Bits
   // no additional carry
   v.l4 = v.l4 & maskLow51Bits    // 丢弃的顶位正是 −2²⁵⁵
   ```

   当 c=1 时，整条链规范化的净效果是 `V + 19 − 2²⁵⁵ = V − p`（最后对 `l4` 的掩码丢弃第 255 位的那个进位）；c=0 时为空操作。**条件判断没有写成 `if`，而是编成进位与乘法**，因此规范化本身是常量时间的。我用仿真验证了乘法全最大值的惰性输出（`V = 规范余 + p`，商 1）经此过程得到正确规范字节；`TestSetBytesRoundTrip` 等快速测试也覆盖随机/边界元素的 `reduce()` 幂等性。

### 4.3 打包与宽输入

`bytes()` 把五个 51 位 limb 拼成四个 64 位小端字（`fe.go:238-246`），位移量 `102−64=38`、`64−51=13`、`153−128=25`、`192−153=39` 都与位布局图（`fe.go:231-236`）一致；这是 v1.2.0 替换旧的逐位 `PutUint64`+`out[off] |= bb` 循环后的写法，消除了循环与逐字节读改写。

`SetWideBytes`（`field/fe_extra.go:19-50`）处理 64 字节（512 位）宽输入：拆成两个 `SetBytes`（各忽略最高位），按

```
v = lo + loMSB·2²⁵⁵ + hi·2²⁵⁶ + hiMSB·2⁵¹¹
  ≡ lo + loMSB·19 + hi·2·19 + hiMSB·2·19²   (mod p)
```

把四项折叠进 limb（`fe_extra.go:31-47`），再 `carryPropagate()`。注释给出 `l0` 上界约 52+5+6+10 位之和，明确"fits in a uint64"——这是"折叠恒等式 + 位界论证"模式在更宽输入上的复用。

`Mult32`/`mul51`（`fe.go:314-336`）用 `bits.Mul64(a, uint64(y))`（y 为 uint32）把 64×32 乘积拆成低 51 位 `lo` 与高位 `hi = (mh<<13)|(ml>>51)`，并把 `19·x4hi` 直接并入 `l0` 完成顶列折叠；注释论证 hi 只有约 32 位、加上残余不超过 52 位包络，故跳过完整进位传播。

---

## 5. 字长假设如何贯穿：平台后端与常量时间

### 5.1 构建选择矩阵（实测）

| 平台 / 标签 | 选中的 `feMul/feSquare` | 证据 | 实测结果 |
|---|---|---|---|
| linux/amd64，默认 | `field/fe_amd64.s`（MULQ 汇编） | `fe_amd64.go:3` `//go:build !purego` + 文件名 `_amd64`；`.s:3` 同标签 | `go test ./...` 全部 ok（go1.24.13） |
| linux/amd64，`-tags purego` | `feMulGeneric/feSquareGeneric` | `fe_amd64_noasm.go:5` `//go:build !amd64 \|\| purego` | `go test -tags purego -count=1 ./field/` ok（2.9s） |
| linux/386（32 位字长） | 通用路径（`bits.Mul64` 半字分解） | 文件名 `_amd64` 后缀排除汇编；同 noasm 标签命中 `!amd64` | `GOARCH=386 go test -count=1 ./field/` **ok（19.8s）** |
| linux/arm64、riscv64 | 通用路径（本树无对应汇编） | 同上 | `GOARCH=arm64 go build ./...`、`GOARCH=riscv64 go build ./field/` 均成功 |

值得注意：上游 v1.1.0 的 `field/` 还带有 `fe_arm64.go/fe_arm64.s/fe_arm64_noasm.go`（arm64 汇编后端），而本快照（=v1.2.0）已删除这三个文件——当前在 arm64 上依赖编译器对 `bits.Mul64` 的内联 lowering + 通用 Go 调度。这是一个明确的取舍信号：**维护一套与通用实现逐行对应的汇编（还要用 avo 生成器和差分测试保证一致）换来的性能，在通用路径 + 现代编译器内联下被认为不再值得**。

### 5.2 为什么平台字长变化不破坏正确性

- 算法证明全部建立在**固定 64 位 `uint64` 运算 + 128 位乘积原语**之上，而不是 `uint` 的原生字长。32 位平台上 `uint64` 仍是 64 位，`bits.Mul64` 仍返回精确 128 位乘积（其通用体只用 32×32→64 的半字乘法与显式进位），所以 §3 的位界与折叠公式原样成立。
- 平台相关的只有"64 位乘法是一条指令还是一条模拟序列"。两条执行路径的**数值语义被 `TestFeMul/TestFeSquare` 的快速差分锁死**（amd64 上汇编 vs 通用逐字段相等）；386 上虽无汇编可比对，但通用路径本身被全套 quick/固定向量/别名/反演测试覆盖，且我的位级仿真与 Go 探针在 386 二进制下产出与 amd64 完全相同的中间 limb 与字节。
- 构建约束防止了最危险的错配：amd64 汇编里的 `MULQ`、64 位寄存器名和 `$0x33` 移位不可能被编译进 32 位/arm64 二进制（文件名 GOARCH 后缀 + build tag 双重过滤）。若有人把 limb 改成原生 `uint` 或在非 amd64 启用该 `.s`，51 位 limb 在 32 位字中根本无法存储、`MULQ` 也不存在——构建/测试会立即失败，而不是静默出错。

### 5.3 常量时间性质及其与字长的关系

**字段层的 secret-dependent 控制流为零**：

- `feMulGeneric/feSquareGeneric`、`carryPropagate`、`reduce`、`Add/Subtract/Negate`、`Mult32` 都是直线代码；`fe_amd64.s` 全文只有 `MOVQ/LEAQ/MULQ/ADDQ/ADCQ/SHLQ/SHRQ/ANDQ/IMUL3Q/RET`，**没有任何条件/无条件跳转**。
- 条件选择被编译为掩码算术：`mask64Bits(cond) = ^(uint64(cond)-1)`（`fe.go:258`，依赖 `cond∈{0,1}`），`Select` 用 `(m & a) | (^m & b)`（`fe.go:261-269`），`Swap` 用 `m & (v^u)` 异或交换（`fe.go:272-289`）。这些原语被 Edwards 加法律的常数时间条件交换/选择大量使用（`edwards25519.go:400-425`、`extra.go:360-397`、`tables.go:96-113` 的 `subtle.ConstantTimeByteEq` + `Select`）。
- 相等比较先规范化再用 `crypto/subtle.ConstantTimeCompare`（`fe.go:252-255`）；`IsNegative` 只读规范编码首字节的最低位（`fe.go:292-294`）。
- 所有内存访问的偏移都是编译期常量（`0(AX), 8(CX), 32(BX)`…），没有基于秘密值的数组索引或查表；唯一的查表（`tables.go`）用 `ConstantTimeByteEq` 产生掩码后 `Select` 整个点，而非按秘密下标取项。

**字长变化对常量时间的影响是间接但真实的**：

- 在 32 位平台，`bits.Mul64` 的模拟序列由固定数量的 32 位乘法/加法组成，无分支、无数据相关循环，因此**调度级常量时间性质保持**；但指令数增多、微架构时序特性不同，若未来引入带数据相关分支的 32 位专用优化（例如按 limb 实际位长跳过乘法），就会重新引入时序侧信道——当前代码没有这种优化。
- 在 amd64 上，汇编依赖 `MULQ/ADCQ` 等指令的延迟不随操作数变化（主流 x86-64 微架构上整数乘法为数据无关延迟）；Go 编译器对 `bits.Mul64` 的 intrinsic  lowering 同样生成单条宽乘法。
- **标量层提供了本快照中最直接的"字长/比较 ↔ 常量时间"证据**。v1.1.0 的 `isReduced` 用字节循环且在循环内 `return false/true`（数据相关早返回，构成时序泄漏）；当前树改为把 32 字节拆成 4 个 `uint64`，用 `bits.Sub64` 借位链一次算完 `l−s`，以末端借位判定 `s ≤ l−1`（函数 `scalar.go:178` 起，借位链 `:195-198`）：

  ```go
  _, b := bits.Sub64(l0, s0, 0)
  _, b = bits.Sub64(l1, s1, b)
  _, b = bits.Sub64(l2, s2, b)
  _, b = bits.Sub64(l3, s3, b)
  return b == 0
  ```

  （借位链在 `scalar.go:195-198`，`isReduced` 函数始于 `scalar.go:178`）这与字段层的哲学一致：**用固定字长的宽字运算和进位/借位链把比较变成直线算术**。`scalar_fiat.go` 由 Fiat-Cryptography 以 `machine_wordsize = 64`（`scalar_fiat.go:7`）生成 4×uint64 Montgomery 算术（类型见 `scalar_fiat.go:49-51`），并自带无分支条件移动 `fiatScalarCmovznzU64`（`scalar_fiat.go:71-75`：`x1 := uint64(arg1)*0xffffffffffffffff; out = (x1 & arg3) | ((^x1) & arg2)`），其头注释还记录了边界后置条件与"输入必须严格小于模数且处于唯一饱和表示"的前置条件。

---

## 6. 边界观察：`Subtract` 偏置减法在 52 位极值角的回绕缺口

本节是分析中发现的最细微的不变量问题，给出完整证据链与影响评估。

### 6.1 偏置常数的代数含义

`Subtract`（`field/fe.go:97-106`）：

```go
// We first add 2 * p, to guarantee the subtraction won't underflow, and
// then subtract b (which can be up to 2^255 + 2^13 * 19).
v.l0 = (a.l0 + 0xFFFFFFFFFFFDA) - b.l0
v.l1 = (a.l1 + 0xFFFFFFFFFFFFE) - b.l1
v.l2 = (a.l2 + 0xFFFFFFFFFFFFE) - b.l2
v.l3 = (a.l3 + 0xFFFFFFFFFFFFE) - b.l3
v.l4 = (a.l4 + 0xFFFFFFFFFFFFE) - b.l4
return v.carryPropagate()
```

注意这两个常量是 **13 位十六进制数（52 位量级），不是 64 位偏置**：

- `0xFFFFFFFFFFFDA = 2⁵² − 38`（脚本断言验证）
- `0xFFFFFFFFFFFFE = 2⁵² − 2`

把五个 limb 偏置按基数 2⁵¹ 求和（精确整数，不计 uint64 回绕）：

```
B = (2⁵²−38) + (2⁵²−2)·(2⁵¹ + 2¹⁰² + 2¹⁵³ + 2²⁰⁴)
  = 2·2²⁵⁵ − 38
  = 2²⁵⁶ − 38
  = 2·(2²⁵⁵ − 19) = 2p
```

（中间的望远镜消去：`2⁵² = 2·2⁵¹`，展开后 `2B₅₁` 项与相邻的 `−2·B₅₁^i` 项两两抵消，只剩最高的 `2·(2⁵¹)^5` 与常数 −38。）因此设计意图是：**给 `a−b` 整体加上 2p**，使每个 limb 的 `a_i + C_i − b_i` 在正常包络下非负，随后 `carryPropagate`/`reduce` 再把多出的 p 倍数消掉，且全程模 p 同余。

### 6.2 极值角的下溢与幻影进位

"limb < 2⁵²" 的字面承诺包含 `2⁵²−1`。此时裸表达式在少数角点为小负数：

- 对 `i≥1`，`C_i = 2⁵²−2`：当 `a_i=0 且 b_i=2⁵²−1` 时，`t_i = −1`；
- 对 `l0`，`C0 = 2⁵²−38`：当 `a_l0=0 且 b_l0 ≥ 2⁵²−37` 时，`t0 ∈ [−37, −1]`。

Go 的 `uint64` 减法对负结果定义为模 2⁶⁴ 回绕：`u_i = 2⁶⁴ − d`（d≤37）。后续 `carryPropagate` 把这个 64 位字当作 radix-2⁵¹ 系数，取出的"进位"变成

```
u_i >> 51 = (2⁶⁴ − d) >> 51 = 2¹³ − 1 = 8191
```

而不是小负数应有的**借位 1**。由于 `2⁶⁴ = 2¹³·2⁵¹` 恰好是基数的整数倍，回绕向高位注入了 `2¹³` 个幻影 radix 进位；单遍进位链 + 一遍 `reduce` 的容量是为"每段进位至多几个 bit（实际流水线包络下为 0/1）"设计的，无法把 13 位宽、同时出现在多个 limb 的幻影进位全部正确 reconcile。后续 ×19 折叠只在 2²⁵⁵ 边界按模 p 恒等处理，而幻影项是普通 2 的幂，模 p 不为零——**最终输出不再与 `a−b` 模 p 同余**。

### 6.3 复现证据（Go 与位级仿真双向印证）

构造包内临时探针（已删除，未留在工作区），对 `Negate` 一个五 limb 全为 `2⁵²−1` 的 `Element`：

```
原始 Subtract limb（Go 实测，与 Python 仿真逐位相同）:
  l0 = 0xffffffffffffffdb  (= 2^64 − 37)
  l1..l4 = 0xffffffffffffffff (= 2^64 − 1)
Subtract 内 carryPropagate 后:
  [0x8000000025fc8, 0x8000000001ffe, ×4]
Bytes()→reduce 后最终 limb:
  [0x25fdb, 0x1fff, 0x1fff, 0x1fff, 0x1fff]
实际规范字节（大端）:
  0000000001fff0000000003ffe0000000007ffc000000000fff8000000025fdb
数学期望 (−A mod p)（大端）:
  7fffffffffffeffffffffffffdffffffffffffbffffffffffff7ffffffffffc8
```

该结果在 **amd64 默认（Subtract/carryPropagate 为 Go 代码）、`-tags purego`、`GOARCH=386`** 三种配置下逐字节一致——证明它是纯语义/不变量问题，与平台字长和汇编后端无关。

确定性位级扫描（20 万组 52 位随机 limb + 强制角点）结果：

| 用例 | 结果 |
|---|---|
| `a=0, b=[2⁵²−1]×5`（全最大值取负） | 不一致 |
| `a=0, b0=2⁵²−37`（l0 下溢 −1） | 不一致（reduce 中 c=1） |
| `a=0, b0=2⁵²−38`（l0 恰为偏置，t0=0） | **一致** |
| `a=0, b1=2⁵²−1`（单个高 limb 角点） | 不一致（c=1） |
| `a=b=[2⁵²−1]×5` | 一致（`(a+C)−b` 中间无下溢） |
| `a=[2⁵²−1]×5, b=0` | 一致 |
| 200k 随机对 + 399 个强制回绕角点 | **399 个发生 uint64 回绕的用例全部不一致，其余全部一致**（错例数 == 回绕用例数） |

Go 侧 2 万组随机 `Subtract` 对照 `math/big` 全部通过——因为随机 limb 命中"高 limb 恰为 2⁵²−1 且对应低位为 0"的联合角点概率约 2⁻¹⁰⁴/ limb，而 `fe_test.go` 的加权向量把 52 位极值只放在 `l0`、高 limb 用 51 位集合，恰好绕开了这个相关角。

### 6.4 可达性与影响定级

- **公开 API 不可达**：外部无法直接构造 limb；所有 `Element` 经 `SetBytes`（limb 掩码到 51 位，`fe.go:200-214`）、`SetWideBytes`（经 `carryPropagate` 收紧）、`Zero/One` 或运算输出获得。乘法/平方输出 limb 实际包络约 `< 2⁵¹ + 2¹⁰`（第二链进位 `rr_i>>51` 约 9–10 位以内），`Add/Subtract` 的 CP 输出约 `< 2⁵¹ + 2¹⁸` 的理论松界、实际输入下为 `2⁵¹ + 小进位`。在这条流水线维持的包络内，`a_i + C_i ≥ b_i` 恒成立（高 limb 最坏 `b_i < 2⁵¹ + O(2^10) ≪ 2⁵²−2 + a_i`），§6.2 的回绕不会发生。
- **因此它不是当前版本可经网络输入触发的正确性/安全漏洞**；全套官方测试、交叉实现差分、Ed25519/Ristretto 向量与我在三平台的测试均通过。
- **真实影响是"契约脆弱性"**：文档把不变量写成"limbs lower than 2^52"（`fe.go:27`），但 `Subtract` 的偏置技巧实际要求更强的隐式包络（偏置减法不回绕）。任何未来的内部调用方、新运算（例如直接复用裸 limb 的批量算法）、白盒 fuzz 或把 `Element` 导出/跨包构造的改动，都可能把该角点变成实际错误；且失败模式是**静默给出非同余结果**（不像构建错误或 panic），在密码学库中属于值得记录的不变量缺口。
- 与 CVE-2026-26958 同构：后者也是"方法对接收器状态有未声明前置条件（必须是单位元），零值/非单位元接收器导致错误点甚至与所有点 `Equal`"（NVD 描述原文：*"If the method is called on the zero value, MultiScalarMult returns an invalid point that compares Equal to every other point"*；修复为 `extra.go:273` 无条件 `v.Set(NewIdentityPoint())`，v1.1.0 的 `extra.go` 对应循环直接以调用方 `v` 为累加器、无复位）。类型系统（`Point` 含不可比较标记 `incomparable`，`edwards25519.go:29-39`）与 `checkInitialized`（只检查输入点，`edwards25519.go:41-47`）都没有强制接收器不变量——字段层的 limb 包络是同一类问题的底层版本。

---

## 7. 影响评估（按维度）

### 7.1 结果正确性

- **主流路径（解码 → 运算 → 编码）在所有受支持平台正确**，有数学证明（位界 + 折叠恒等式）、`math/big` 预言机、汇编/通用差分、固定测试向量与全量测试四重保证；本报告复跑 `go test ./...`、`-tags purego`、`GOARCH=386 -count=1` 均通过。
- **平台字长切换不改变结果**：固定 `uint64` 表示 + `bits.Mul64` 精确宽乘是跨平台的基石；386 实测与 amd64 位级一致。
- **唯一已证实的正确性缝隙**是 §6 的 `Subtract/Negate` 极值角，仅在违反流水线实际包络的白盒 limb 状态下触发，当前 API 不可达；建议作为硬化项而非应急修复。

### 7.2 常量时间与侧信道

- 字段算术核心在通用与汇编后端均为无分支直线调度，条件归约/选择/交换全部算术化；比较走 `subtle`；无秘密相关索引或变长循环。**字长变化本身不引入分支**，32 位模拟宽乘仍是固定序列。
- 真正的时序风险来自**未来改动**而非现状：若为性能在任一后端加入按操作数位长的分支、数据相关的进位跳过、或把秘密输入用于内存索引，上述不变量与测试都不会自动拦截时序回归（现有测试不含 timing 断言）。v1.1.1 线对 `isReduced` 的重写说明项目维护者对这类问题敏感且愿意以固定字长借位链消除早返回。
- 汇编后端的常量时间论证依赖目标微架构上 `MULQ` 延迟数据无关；这是行业通行假设，但跨微架构（尤其低端 32/64 位核）未被正式验证。

### 7.3 性能与工程

- amd64 汇编把 25 次左右宽乘与两遍链压进单函数、避免 Go 边界与寄存器溢出；我在 20 万次固定迭代下粗测 `BenchmarkMultiply` 汇编约 22 ns/op、`purego` 通用约 34 ns/op（同机单次运行，仅作量级参考）。`Add` 这类极简运算通用路径因内联反而可能更优（v1.1.0 注释）。
- 通用路径零架构维护成本且可移植到任意 Go 支持的字长；v1.2.0 删除 arm64 汇编、保留 avo 生成器源码（`field/_asm/` 有独立 `go.mod`，通过 `//go:generate` 生成 `.s` 与 stubs），表明项目在"性能收益 vs 双后端一致性维护"之间倾向于让编译器承担更多。

---

## 8. 可行取舍与建议

| 方案 | 做法 | 收益 | 代价/风险 | 评价 |
|---|---|---|---|---|
| **A. 维持现状 + 补证据（推荐）** | 保留 uint64/51-bit/双后端与 quick 差分；把 §6 角点固化为回归测试（包内测试构造全 52 位极值 limb，断言 `Bytes()` 与 `big.Int` 一致或明确记录其为 unsupported 状态）；在 `Element` 文档中把不变量写精确（"运算间 limb 处于 <2⁵¹+小进位 的流水线包络"或显式声明仅保证经公开 API 得到的元素） | 零风险、锁定现有正确行为、防止未来重构踩坑 | 不消除理论缝隙 | **首选**：当前 API 面无实际暴露 |
| **B. 硬化 `Subtract` 偏置路径** | 让偏置减法在**任意 `<2⁵²` limb** 下都不发生 uint64 回绕，例如：把偏置拆成"先加 `2⁵¹` 级借位安全的两步"、或用显式借位传播重写五 limb 减法（按 radix 2⁵¹ 做带借位减法，借位在 limb 间传递，顶借位按 `+2p` 语义处理），再交 `carryPropagate`；同时保留与汇编/通用的差分 | 闭合 §6 缝隙，使文档不变量名副其实；改动局限于 `fe.go` 一个函数 | 需要重新证明边界并跑全量/别名/quick；`Negate` 热路径略增指令；需确认不影响与 `fe_amd64.s` 无关（Subtract 本就是 Go） | 若库要支持白盒/扩展 API 或被下游 fork 直接操作 limb，值得做 |
| **C. 引入原生字长双表示（fe32/fe64）** | 64 位平台用现方案；32 位平台改用 10×uint32、26-bit radix（乘积用 uint64），即经典 ed25519-donna 布局 | 32 位平台上乘法用原生 32×32→64，避免 `Mul64` 半字模拟；表示与机器字长严格匹配 | 两套位界证明、两套归约/折叠、两套测试与潜在的结果漂移；正是本报告主题所警示的"字长变化同时影响正确性与 CT"的高维护形态；Go 的 32 位目标（386/arm）在密码场景已少见 | 不推荐，除非有明确的 32 位性能/认证需求 |
| **D. 字段层全面 Fiat 化** | 像 `scalar_fiat.go` 那样用 Fiat-Cryptography 按 `machine_wordsize=64` 生成字段 Montgomery 算术（含形式化边界注解与 cmov） | 边界由工具证明、常量时间原语统一、跨架构生成一致 | 字段坐标全部转 Montgomery 域会触及 `Point` 公式与打包（`Bytes` 需 from-Montgomery），API/内部结构大改；生成代码体积大、可读性下降；当前手写实现已有充分证明与测试 | 长期可选；对本任务范围过重 |
| **E. 恢复/新增多架构汇编** | 用 `field/_asm` 的 avo 框架重新生成 arm64（v1.1.0 曾有）乃至 riscv64 后端，复用 `TestFeMul` 差分 | 低端 64 位核性能提升；汇编调度可做更细的 CT 审计 | 每个架构一份生成产物 + CI 矩阵 + 差分维护；v1.2.0 已主动移除 arm64 asm，说明收益/维护比不佳 | 有明确性能 SLO 时再做；务必保留纯 Go 回退与 `purego` 标签 |
| **F. 加强常量时间验证** | 增加基于阀值/指令计数或专门工具（如 timing 测试、`go` 覆盖下的分支审计）的 CI；对 `isReduced`/`Select` 等保留无分支约束的代码评审清单 | 防未来回归 | 时序测试易 flaky；形式化 CT 验证成本高 | 作为流程补充，无需改代码 |

**总体建议**：采用 **A 立即执行**（补边界回归测试 + 精确化不变量文档，本报告的仿真脚本结论可直接转成包内测试用例）；若该库的下游存在直接构造/复用 `field.Element` 的需求或任务要求消除极值角，则执行 **B**；平台后端维持"amd64 汇编 + 全平台通用 `bits.Mul64`"的现状（对应方案 A/E 的平衡），不要转向 C 的双字长表示。安全修复层面，本快照已包含 CVE-2026-26958 的接收器复位修复与 `isReduced` 常量时间重写，建议确认分发的下游版本均 ≥ v1.1.1（NVD 标注 ≤1.1.0 受影响）。

---

## 9. 源码证据索引（关键行号）

| 主题 | 位置 |
|---|---|
| Element 五 limb 表示与 `<2⁵²` 不变量 | `field/fe.go:23-33` |
| 51 位掩码 | `field/fe.go:35` |
| `reduce()` 无分支条件减 p（c 链、`+19c`、顶掩码） | `field/fe.go:54-84`（c 链 62-66，修复 70-81） |
| `Add` / `Subtract`（2p 偏置常数）/ `Negate` | `field/fe.go:87-111`（常数 100-104） |
| `SetBytes` 非对齐装载与 51 位掩码 | `field/fe.go:194-217` |
| `Bytes` 调用 reduce 与 4×64 打包 | `field/fe.go:220-249` |
| `Equal` 常量时间比较 | `field/fe.go:252-255` |
| `mask64Bits/Select/Swap` 掩码 CT 原语 | `field/fe.go:258-289` |
| `Multiply/Square` 分派 | `field/fe.go:302-311` |
| `Mult32/mul51`（64×32 拆分与顶折叠） | `field/fe.go:314-336` |
| `uint128/mul/addMul/mul19/addMul19/addMul38` | `field/fe_generic.go:9-49` |
| `shiftRightBy51`（≤115 位前置条件） | `field/fe_generic.go:51-54` |
| `feMulGeneric` 折叠公式与 111/107 位证明 | `field/fe_generic.go:56-184`（证明 136-161，链 163-183） |
| `feSquareGeneric`（38 合并） | `field/fe_generic.go:186-257` |
| `carryPropagate`（13 位进位论证） | `field/fe_generic.go:259-272` |
| amd64 汇编构建标签与 noescape 声明 | `field/fe_amd64.go:1-15` |
| 非 amd64/purego 回退 | `field/fe_amd64_noasm.go:5-11` |
| 汇编 feMul（MASK/SHL13/IMUL19/SHR51/ADC） | `field/fe_amd64.s:8-231`（关键 183-222） |
| 汇编 feSquare | `field/fe_amd64.s:234-398`（关键 349-389） |
| avo 生成器与 `shiftRightBy51/maskAndAdd` 模板 | `field/_asm/fe_amd64_asm.go:20-26,287-305` |
| `SetWideBytes` 64 字节折叠 | `field/fe_extra.go:19-50` |
| 52 位随机/加权边界生成器、`isInBounds` | `field/fe_test.go:34-104` |
| 汇编↔通用 quick 差分 | `field/fe_test.go:492-534` |
| 别名矩阵测试 | `field/fe_alias_test.go:87-140` |
| `isReduced` Sub64 常量时间借位链（v1.1.1 线硬化；链在 195-198） | `scalar.go:159-201` |
| Fiat 64 位字长标量（`machine_wordsize=64`）与 cmov 掩码 | `scalar_fiat.go:7,49-51,71-75` |
| CVE-2026-26958 修复：MultiScalarMult 复位接收器 | `extra.go:246-298`（复位在 `extra.go:273`；v1.1.0 对应无复位） |
| Point 坐标表示与 `checkInitialized` | `edwards25519.go:29-47,72-74` |
| `math/bits.Mul64` 32 位半字通用实现（工具链证据） | `$GOROOT/src/math/bits/bits.go:470-484` |

---

## 10. 复现实验记录

以下命令均在本工作区实际执行（临时探针测试与仿真脚本在报告完成后已移除，工作区仅保留本报告）：

```bash
go version                                   # go version go1.24.13 linux/amd64
go test ./...                                # ok  edwards25519 6.15s / field 2.79s
go test -tags purego -count=1 ./field/       # ok  2.91s（纯 Go 通用路径）
GOARCH=386 GOOS=linux go test -count=1 ./field/   # ok  19.76s（32 位字长通用路径）
GOARCH=arm64 GOOS=linux go build ./...       # arm64-build-ok
GOARCH=riscv64 GOOS=linux go build ./field/  # riscv64-build-ok
go vet ./field/                              # 无输出
gofmt -l field/ *.go                         # 无输出
```

独立位级仿真（Python 标准库，逐行镜像 `carryPropagate/reduce/Subtract` 与列累加）与包内临时 Go 探针（直接调用未导出的 `mul/addMul19/shiftRightBy51/feMulGeneric` 与 `Element.Subtract/Negate`，以 `math/big` 为预言机）结论一致：

- 最坏 52 位 limb 下 r0..r4 位长 111/110/110/109/107；`shiftRightBy51` 在 ≤115 位精确；
- 乘法/平方 2000 组随机 + 极值对 `math/big` 规范化结果全部一致，输出满足 `isInBounds`；
- §6 极值角在 Go（amd64/purego/386）与 Python 中产出相同的错误字节；20 万组扫描中错例与 uint64 回绕用例一一对应（399/399）；
- 与上游缓存比对：工作区 Go 源码 == `filippo.io/edwards25519@v1.2.0`；v1.1.0→当前的 `isReduced` 早返回循环→`bits.Sub64` 链、`MultiScalarMult` 接收器复位、`Bytes` 打包重构、`carryPropagate` 等价重写、arm64 汇编移除均经 `diff -u` 确认；
- CVE-2026-26958 描述与修复版本经 NVD API 核实（≤1.1.0 受影响，1.1.1 修复）。

---

## 11. 参考来源

- [CVE-2026-26958 — NVD](https://nvd.nist.gov/vuln/detail/cve-2026-26958)（`filippo.io/edwards25519` MultiScalarMult 接收器不变量缺陷，1.1.1 修复）
- [OSV AZL-78123](https://osv.dev/vulnerability/AZL-78123)
- [filippo.io/edwards25519 仓库与文档](https://pkg.go.dev/filippo.io/edwards25519)（工作区 `README.md`、`doc.go`）
- 源码内引用的上游派生脉络：Go 标准库 `crypto/ed25519/internal/edwards25519`、Adam Langley 实现、George Tankersley 性能改进、Henry de Valence 的 ristretto255 工作（见 `README.md:10-12`）
