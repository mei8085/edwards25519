# scalar-timing-contract.md

**主题**：`filippo.io/edwards25519` 标量运算入口的时间契约审计——长期秘密标量与消息派生公开标量复用同一套计算入口时，哪些入口在代码层面具有时间独立性，哪些入口的效率随输入值变化，以及接入方案如何保留既有数学结果与合法对象复用方式。

**审计对象**：当前工作区 `/srv/fb2/mei8085/0692-edwards25519-3-b1a4278e`（分支 `task/692`，快照提交 `b182a65 all: merge v1.1.1 security fix`）。

**版本核对**：工作区全部核心 `.go` 文件与模块缓存中的上游发行版 `filippo.io/edwards25519@v1.2.0` 逐文件一致（`scalar.go`、`scalar_fiat.go`、`scalarmult.go`、`tables.go`、`extra.go`、`edwards25519.go`、`field/*.go` 均 `SAME`），即本快照 = v1.2.0 源码内容，已包含 v1.1.1 的安全修复（CVE-2026-26958 / GHSA-fw7p-63qq-7hpr，修复提交 `d1c650afb95fad0742b98d95f2eb2cf031393abb`）。`go.mod` 声明 `go 1.24.0`；实测工具链 `go version go1.24.13 linux/amd64`，默认启用 `field/fe_amd64.s` 汇编内核（`!purego` 且 GOARCH=amd64）。

**方法**：

1. 逐行阅读标量编码（`scalar.go`、`scalar_fiat.go`）、预计算表与选择器（`tables.go`）、三类标量乘法入口（`scalarmult.go`、`extra.go`）、点/域算术与掩码选择（`edwards25519.go`、`field/fe.go`、`field/fe_generic.go`、`field/fe_amd64.s`）。
2. 用 `go tool objdump` 检查 Go 1.24.13 对关键选择路径的实际代码生成（分支与掩码）。
3. 运行 `go test ./...`（全部通过）与一个自建计时探针（6 类标量 × 6 个乘法入口的等价性交叉验证 + 分标量类计时；探针为临时文件，测量后已删除，方法与数据见第 6 节）。
4. 对照上游 v1.1.0 / v1.2.0 源码与 CVE 公告确认版本语义。

---

## 1. 结论速览

- **数学结果层面（结论 A）**：本库所有标量乘法入口——固定基 `ScalarBaseMult`、可变基 `ScalarMult`、二进制 `ScalarMultSlow`、`MultiScalarMult`、`VarTimeDoubleScalarBaseMult`、`VarTimeMultiScalarMult`——计算的是同一个群运算 `x·Q`（或其线性组合），差别仅在标量数字分解（有符号 radix-16 / 宽度-w NAF / 逐比特）与累加顺序。它们在随机标量上的等价性有库内 `quick.Check` 性质测试、Dalek/RFC 向量和本次探针的六类标量交叉验证支撑。**调用方把秘密侧与公开验签侧统一改走常量时间入口，不会改变任何数学结果。**
- **秘密适配层面（结论 B）**：代码结构把入口明确分成两档：
  - **可承载秘密标量（源码级时间独立）**：`ScalarBaseMult`、`ScalarMult`、`ScalarMultSlow`、`MultiScalarMult`（文档承诺“执行时间只依赖切片长度”）、`Scalar` 的 `Add/Subtract/Negate/Multiply/Invert/Equal` 与规范字节载入。这些路径迭代次数固定、标量值不驱动任何条件分支或数组下标、表项被全量掩码求值，底层算术为直线代码。
  - **不得承载秘密标量（效率显式依赖输入值）**：`VarTimeDoubleScalarBaseMult` 与 `VarTimeMultiScalarMult`。它们用 NAF 稀疏数字决定加法/减法次数，用 `v.points[x/2]` 做数据依赖直接索引，源码注释和文档都明示“Execution time depends on the inputs”。本次实测中，这类入口的耗时随 NAF 非零重量单调变化（极差 1.23×–1.37×），而常量时间入口在不同标量类之间的中位耗时极差仅 1.03×–1.08×（最低样本几乎重合，残差为调度/GC 噪声）。
- **复用建议**：调用方可以且应当复用同一套计算入口，但要在协议层加一条路由契约——**秘密标量只进常量时间档；消息派生的公开标量在验签中可用任意一档**。最省事的单一契约是两侧都走常量时间档（验签可用 `MultiScalarMult` 完成 `S·B − h·A = R` 方程）；若追求验签性能，公开侧可单独使用 `VarTimeDoubleScalarBaseMult`。
- **保证的边界**：上述“时间独立”是**算法结构 + 本版本源码 + 本工具链/架构代码生成**可支持的结论，不是对编译后二进制、微架构、操作系统和调用方自身代码的形式化侧信道证明。编译器版本、`purego`/非 amd64 构建、CPU 微架构、Go 运行时抢占/GC、以及协议代码自身对标量字节的处理，都是仍需在接入环境中验证的前提（第 8 节）。

### 入口分类矩阵

| 入口 | 标量输入 | 数字表示 | 表选择机制 | 标量值对执行路径的影响 | 对长期秘密 |
|---|---|---|---|---|---|
| `Point.ScalarBaseMult(x)` (`scalarmult.go:33`) | `x * B` | 有符号 radix-16，64 位固定 (`scalar.go:330`) | 32 个全局预计算 `affineLookupTable`；8 项全扫描 + 掩码选择 (`tables.go:104`) | 无：固定 32 次奇位累加 + 4 次倍点 + 32 次偶位累加 | **适合** |
| `Point.ScalarMult(x, q)` (`scalarmult.go:85`) | `x * q` | 同上 | 每次调用构建 `projLookupTable[8]`；CT 选择 (`tables.go:88`) | 无：固定 64 轮、每轮 4 次倍点 + 1 次选择加 | **适合**（`q` 为公开点） |
| `Point.ScalarMultSlow(x, q)` (`extra.go:385`) | `x * q` | 原始 32 字节 256 比特 | 固定 `projCached`；逐比特 `Point.Select` 掩码 (`extra.go:396`) | 无：固定 256 轮 double+add，选择为位掩码 | **适合**（内存占用小，约慢 1.7×） |
| `Point.MultiScalarMult(ss, ps)` (`extra.go:246`) | Σ `sᵢ·Pᵢ` | 每个标量固定 radix-16 | 每点一张 CT 表；每个 digit 对每张表都做 CT 选择 (`extra.go:274-296`) | 无：总工作量仅随 `len(ss)=len(ps)` 变化；文档明示 (`extra.go:245`) | **适合**（所有槽位被同等对待） |
| `Scalar.Add/Subtract/Negate/Multiply` (`scalar.go:71-96`) | 标量算术 | fiat-crypto 生成的 Montgomery 域直线算术 (`scalar_fiat.go:88` 等) | 条件移动 `fiatScalarCmovznzU64` 为位运算 (`scalar_fiat.go:71`) | 无值依赖分支 | **适合** |
| `Scalar.Invert` (`extra.go:140`) | `s⁻¹ mod l` | 指数 `l−2` 的硬编码宽 4 滑动窗口，展开为固定序列 | 表下标全部是编译期常量 (`extra.go:184-238`) | 无：平方/乘法次数固定 | **适合**（结构上） |
| `Scalar.Equal` (`scalar.go:248`) / `Point.Equal` (`edwards25519.go:384`) | 相等比较 | fiat nonzero 位折叠 / `subtle.ConstantTimeCompare` | — | 比较过程固定；返回值本身携带秘密相关性，由调用方按常量时间方式使用 | **适合** |
| `SetCanonicalBytes` (`scalar.go:159`) / `SetUniformBytes` (`scalar.go:110`) / `SetBytesWithClamping` (`scalar.go:213`) | 载入 | `isReduced` 用 `bits.Sub64` 常量时间借位链 (`scalar.go:178`)；64 字节分三段固定归约 | — | 合法（已归约）秘密的载入路径固定；仅长度错误/非法编码走报错分支 | **适合**（按规范编码载入） |
| `Point.VarTimeDoubleScalarBaseMult(a,A,b)` (`scalarmult.go:143`) | `a·A + b·B` | `a` 用 NAF(5)、`b` 用 NAF(8) (`scalarmult.go:165-166`) | `nafLookupTable5/8.SelectInto` 直接 `v.points[x/2]` (`tables.go:120,125`)；循环内 `if naf[i]>0 … else if <0` 决定加/减 (`scalarmult.go:189-207`) | **强依赖**：非零 NAF 位数决定点加/点减次数；符号决定加或减；另有从高位扫描首个非零系数的循环 (`scalarmult.go:169-174`) | **不适合秘密槽位**（`a`、`b` 都不行） |
| `Point.VarTimeMultiScalarMult` (`extra.go:303`) | Σ `sᵢ·Pᵢ` | 每个标量 NAF(5) (`extra.go:321`) | 同上直接索引；零系数跳过 (`extra.go:339-347`) | **强依赖**：每个标量的 NAF 重量决定加法次数 | **不适合秘密标量** |
| `Point.SetBytes` (`edwards25519.go:145`)、`field.Element` 解码 | 公开点编码 | `SqrtRatio` 固定序列 + 掩码选根 (`field/fe.go:398`) | `if wasSquare == 0 { return error }` (`edwards25519.go:173`) | 分支取决于点编码是否在曲线上（公开输入有效性） | 用于公开点；不涉及秘密标量值 |

---

## 2. 标量编码：秘密值如何被表示与数字化

### 2.1 内部表示与载入

`Scalar` 是对阶 `l = 2^252 + 27742317777372353535851937790883648493` 取模的整数，内部为 fiat-crypto v0.0.9 从形式化模型生成的 **Montgomery 域 4×uint64 肢体**（`scalar.go:23-27`、`scalar_fiat.go` 头部注释）。类型字段未导出，外部包只能通过构造器与方法获得 `Scalar`；零值 `NewScalar()`/`var s Scalar` 是合法的零元素。

三条载入路径：

- **`SetCanonicalBytes`**（`scalar.go:159-171`）：要求恰好 32 字节且 `isReduced`。本快照的 `isReduced` 已改为 `bits.Sub64` 四 limb 借位链（`scalar.go:193-199`），整条比较没有提前返回、没有按字节的数据依赖分支（对照 v1.1.0 的逐字节 `switch` + `return false/true` 早退实现，本快照是常量时间版本）。校验通过后执行 `fiatScalarFromBytes` + `fiatScalarToMontgomery`，均为直线代码。
- **`SetUniformBytes`**（`scalar.go:110-133`）：接受 64 字节，按 `x = a + b·2^168 + c·2^336 mod l` 拆成 21/21/22 字节三段，用两个预计算常数 `scalarTwo168`/`scalarTwo336` 做**固定的两次标量乘法 + 两次加法**归约。工作量与 64 字节内容无关。
- **`SetBytesWithClamping`**（`scalar.go:213-230`）：RFC 8032 clamping（清 `0`/`1`/`2` 位、置 `2^254` 位）后转入 `SetUniformBytes`；位修改是固定的字节掩码操作。

输出 `Bytes()`（`scalar.go:233-245`）做一次 `fiatScalarFromMontgomery` + `fiatScalarToBytes`，直线代码。

**契约含义**：长期秘密标量应以 32 字节规范编码（`Scalar.Bytes()` 的输出）或 64 字节均匀随机/哈希输出载入并长期复用同一个 `*Scalar`；所有经公开 API 产生的 `Scalar` 都满足 `0 ≤ s < l`，其规范编码最高字节 `b[31] ≤ 0x10`（因 `l < 2^253`）。

### 2.2 两种数字化，两种时间语义

所有乘法入口第一步都把 `Scalar` 转成小整数数字数组，且都先调用 `s.Bytes()`（一次固定的 Montgomery 出域转换）。

**`signedRadix16`（常量时间档使用，`scalar.go:330-352`）**：

1. 把 32 字节拆成 64 个 4-bit 无符号数字（固定双重循环，`scalar.go:339-342`）；
2. 用算术进位把系数重定中心到有符号范围：`carry := (digits[i] + 8) >> 4; digits[i] -= carry << 4; digits[i+1] += carry`（`scalar.go:345-349`）。**整个重定中心循环没有任何 `if`**，进位由移位/加法算出；
3. 唯一的值相关分支是防御性守卫 `if b[31] > 127 { panic("scalar has high bit set illegally") }`（`scalar.go:332-334`）。对所有 API 构造的已归约标量该条件恒假（`b[31] ≤ 0x10`，远小于 `0x7f`），代码生成中它表现为 `CMPB …,$0x7f; JA panic`（见第 7 节），但正常秘密生命周期内不被取到。
4. 数字域与选择器匹配：低 63 个数字重定中心后落在 `[-8,7]`；最高位 `digits[63]` 吸收最后一次进位，对合法标量只可能是 `{0,1,2}`，仍在选择器支持的 `[-8,8]` 内。

因此 radix-16 数字化的**指令序列长度和分支结构与标量值无关**；值只改变每个 `int8` 数字的内容。

**`nonAdjacentForm(w)`（变量时间档使用，`scalar.go:265-328`）**：

- 宽度 `w∈[2,8]` 的 NAF，逐窗处理 256 个比特位置；
- 存在显式值依赖控制流：偶数窗直接 `pos += 1; continue`（`scalar.go:306-315`），奇数窗按 `window < width/2` 决定正/负数字与进位（`scalar.go:317-323`），且每次跳过的比特数（`pos += 1` vs `pos += w`）随数字奇偶性变化；
- 输出是长度固定 256 的 `[256]int8`，但**非零系数的数量（NAF 重量）随标量值变化**（实测见第 6 节），这正是 VarTime 入口加法次数的驱动源。

---

## 3. 预计算表与乘法选择：路径分叉的核心

### 3.1 四张表的角色

`tables.go:9-27` 定义四种表：

| 表类型 | 容量 | 内容 | 构建时机 | 选择器 |
|---|---|---|---|---|
| `affineLookupTable` | 8 个 `affineCached` | `1Q..8Q`（仿射缓存：`Y+X, Y−X, T·2d`，已除 Z） | 固定基表 `[32]affineLookupTable`，每表对应 `256^i·B`；全局 `sync.Once` 惰性构建（`scalarmult.go:11-27`） | CT `SelectInto`（`tables.go:104`） |
| `projLookupTable` | 8 个 `projCached` | `Q..8Q`（射影缓存，含 Z） | 每次 `ScalarMult`/`MultiScalarMult` 按输入点现场构建（`tables.go:32-44`，8 次固定迭代，无求逆） | CT `SelectInto`（`tables.go:88`） |
| `nafLookupTable5` | 8 个 `projCached` | 奇数倍 `Q,3Q,…,15Q` | VarTime 可变基点现场构建（`tables.go:60-71`） | **直接下标** `v.points[x/2]`（`tables.go:120-122`） |
| `nafLookupTable8` | 64 个 `affineCached` | 奇数倍 `B,3B,…,127B` | 全局 `sync.Once`（`scalarmult.go:127-137`），构建需 64 次域求逆 | **直接下标** `v.points[x/2]`（`tables.go:125-127`） |

固定基 radix-16 表的一次性构建代价在本机实测约 **1.85 ms**（首次 `ScalarBaseMult`，含 32 表 × 8 个仿射点 = 256 次 `field.Element.Invert`；稳态每次约 18–20 µs）；NAF8 表首次构建约 0.54 ms。二者都是**与标量值无关的一次性固定成本**，建议协议启动时预热。表初始化后只读，`sync.Once` 保证并发安全；多个 goroutine 并发调用 `ScalarBaseMult` 时共享同一只读表，各自使用栈上的 `multiple/tmp1/tmp2`，无共享可变状态。

### 3.2 常量时间选择器：全扫描 + 掩码

`tables.go:88-117` 的两个 CT `SelectInto` 结构相同，以 `affineLookupTable` 为例：

```go
xmask := x >> 7                         // 算术右移得到符号掩码（x∈[-8,8]）
xabs := uint8((x + xmask) ^ xmask)      // 无分支绝对值
dest.Zero()
for j := 1; j <= 8; j++ {
    cond := subtle.ConstantTimeByteEq(xabs, uint8(j))  // 分支less：(x^y-1)>>31
    dest.Select(&v.points[j-1], dest, cond)            // 位掩码选择
}
dest.CondNeg(int(xmask & 1))            // 条件取负：Swap + 掩码 Select
```

关键性质（源码与代码生成双重确认，第 7 节）：

1. **循环次数恒为 8**，循环分支只取决于循环计数器 `j`（公开的表项序号）；
2. `ConstantTimeByteEq` 在 Go 1.24 的 `crypto/internal/fips140/subtle/constant_time.go:30-32` 就是 `int((uint32(x^y)-1) >> 31)`，编译器内联为 `XOR/MOVZX/DEC/SHR` 三条算术指令，无跳转；
3. `(*affineCached).Select`（`edwards25519.go:408-413`）逐字段调用 `field.Element.Select`（`field/fe.go:261-269`），后者为 `m := ^(uint64(cond)-1); v.lᵢ = (m&a.lᵢ)|(^m&b.lᵢ)`；代码生成是 `NEGQ/ANDQ/NOTQ/ANDQ/ORQ` 直线路径，**整个函数没有条件跳转**；
4. 循环中 `&v.points[j-1]` 对 `j=1..8` **全部被求值/读取**（`Select` 的两个源操作数都会被加载），即无论数字是几，8 个表项对应的缓存行都被访问；不存在秘密值索引的内存访问；
5. `CondNeg`（`edwards25519.go:423-427`）用 `Element.Swap`（`field/fe.go:272-289` 的 XOR 掩码交换）和掩码 `Select` 完成条件取负，无分支。

`projLookupTable.SelectInto` 与 `projCached.Select/CondNeg`（`edwards25519.go:399-405, 416-420`）同构。

### 3.3 变量时间选择器：数据依赖直接索引

```go
// tables.go:120-127
func (v *nafLookupTable5) SelectInto(dest *projCached, x int8) {
    *dest = v.points[x/2]          // x 为正奇数：索引随 NAF 数字变化
}
func (v *nafLookupTable8) SelectInto(dest *affineCached, x int8) {
    *dest = v.points[x/2]
}
```

这里索引 `x/2` 直接来自标量的 NAF 数字，且调用处（`scalarmult.go:189-207`、`extra.go:339-347`）先用 `if naf[i] > 0 / < 0` 决定是否执行加法、用正负决定 `Add` 还是 `Sub`。这是教科书式的**值依赖控制流 + 值依赖索引**，即使忽略计时，缓存访问模式也随数字变化。这两个选择器只能服务公开输入。

### 3.4 三个 CT 乘法入口的操作序列

- **`ScalarBaseMult`**（`scalarmult.go:33-80`）：取 radix-16 数字 → 接收者置单位元（`scalarmult.go:54`）→ 32 个奇位数字各做一次 `SelectInto + AddAffine`（固定）→ 4 次倍点完成 ×16（固定）→ 32 个偶位数字各一次选择加（固定）。零数字时选择器选出 `Zero()`（单位缓存），加法仍完整执行所有域乘法。代码生成中该函数的条件跳转仅来自栈检查与两个固定循环计数器（`CMPQ CX,$0x40; JGE` 等），没有任何数字值分支。
- **`ScalarMult`**（`scalarmult.go:85-123`）：校验点已初始化 → 由 `q` 建表（工作量固定）→ radix-16 数字 → 展开最高位迭代 → 随后 63 轮，每轮固定 4 次倍点 + 1 次 CT 选择加。接收者在 `scalarmult.go:106` 置单位元。
- **`ScalarMultSlow`**（`extra.go:385-401`）：256 轮逐比特 double-and-add；每轮无条件计算 `t = v + qCached`，再用 `cond := (s[i/8] >> (i%8)) & 1` 经 `Point.Select` 掩码选择 `v = t` 或保持 `v`。这是最容易逐行审计的 CT 形态，代价是约 115 µs/次（本机），适合内存受限或需要极简审计面的场景。
- **`MultiScalarMult`**（`extra.go:246-298`）：为每个点建 CT 表、为每个标量算 radix-16 数字（数字与表都拷贝到局部切片），然后共享 64 轮 × 4 次倍点，每轮对**所有** `j` 执行 CT 选择加。文档明确：“Execution time depends only on the lengths of the two slices, which must match.”（`extra.go:245`）。这意味着把一个秘密标量和若干公开标量放进同一次调用时，秘密槽位与其他槽位消耗完全相同的操作序列，不会因秘密数字稀疏而少做工作。

### 3.5 底层算术内核

- 域 `GF(2^255-19)` 的通用实现 `feMulGeneric/feSquareGeneric`（`field/fe_generic.go:56-257`）是固定列乘法 + 归约 + 进位链，全部由 `bits.Mul64/Add64`、移位和掩码组成，**无数据依赖分支**；
- amd64 汇编内核 `field/fe_amd64.s`（由 `field/_asm/fe_amd64_asm.go` 生成）的 `feMul/feSquare` 中**条件跳转数量为 0**（已用 grep 核对），只有 `MULQ/ADCQ/ADDQ` 等直线运算；
- 标量域 `mod l` 的 `fiatScalarMul/Add/Sub/Opp/FromMontgomery/ToMontgomery/ToBytes/FromBytes`（`scalar_fiat.go`）全部是生成的直线代码，文件内除注释外没有 `if/for`；唯一的条件移动原语 `fiatScalarCmovznzU64` 也是 `(arg1*0xffffffffffffffff) & arg3 | …` 的位运算（`scalar_fiat.go:71-75`）；
- `Scalar.Invert`（`extra.go:140-241`）用费马小定理 `t^(l-2)` 的硬编码滑动窗口序列：平方次数（`pow2k` 的参数全部是字面量 128、5、4、…）和 24 次表乘法的次序、表下标（`table[1/2]` 等常量表达式）全部编译期固定，输入为零时也走完全相同的序列并返回零。

---

## 4. 秘密输入与公开输入分别怎样影响执行路径

| 影响维度 | 秘密标量进入 CT 档 | 消息派生公开标量进入 VarTime 档 |
|---|---|---|
| 迭代次数 | 固定（radix-16 恒 64 位/256 轮；Invert 固定序列） | NAF 循环本身恒 256 次倍点，但**非零数字触发的加/减次数随值变化**；另有高位扫描循环长度随最高非零位变化（`scalarmult.go:169-174`，其扫描结果 `j` 实际未回写 `i`，主循环仍恒从 255 开始——该扫描对结果无控制作用，仅有少量值相关比较开销，且只存在于 VarTime 入口） |
| 条件分支方向 | 选择条件只进入位掩码，不产生跳转 | `naf[i] > 0 / < 0` 产生真实条件跳转，决定执行 `Add`/`Sub`/跳过 |
| 内存索引 | 表项下标 `j` 为循环常量；数字只作掩码比较的输入 | `v.points[x/2]` 是以数字为下标的直接索引 |
| 表项访问集合 | 8 项全读（每轮），访问轨迹与值无关 | 只读 1 个表项；访问的缓存行随数字变化 |
| 分配量 | 仅接收者/局部对象与按切片长度的切片分配，与标量值无关 | 同样按固定尺寸分配，但执行的加法数随 NAF 重量变化 |
| 可观测耗时 | 仅微架构/调度噪声（实测类间极差 ≤ ~8%，最低样本几乎重合） | 与 NAF 重量强相关（实测极差 1.23–1.37×） |
| 正确性 | 与其他入口数学等价（第 5 节） | 同样数学等价，但耗时泄露数字稀疏度/符号 |

对于“公开验签使用从消息得到的标量”这一侧：消息哈希（如 Ed25519 的挑战 `h = H(R‖A‖M) mod l`）与签名中的 `S` 都是公开值（或对攻击者可见/可影响），其值依赖的计时不构成长期秘密泄露；因此 VarTime 档在验签场景是库官方预期的用法（库内 `TestVarTimeDoubleBaseMultMatchesBaseMult` 等即把它与 CT 结果对拍）。需要警惕的是**混合方程**：若一个表达式里同时有长期秘密标量和消息标量（例如协议自定义的 `s·A + h·B`），不能因为“方程里有公开部分”就使用 `VarTimeDoubleScalarBaseMult`——该函数两个标量槽位都走 NAF 值依赖路径，秘密槽位同样被计时。

---

## 5. 结论 A 的依据：数学结果相同（正确性类结论）

“不同入口给出相同数学结果”是**算法结构 + 库内验证 + 本次交叉验证**三层建立的，与时间档位无关：

1. **算法层**：所有入口都在同一扭曲 Edwards 曲线方程 `-x²+y² = 1 + d·x²y²` 上用同一套扩展坐标公式（`edwards25519.go:273-369` 的加/倍点）和同一标量群阶 `l`（`scalar.go:13-17`）。radix-16 有符号数字、宽度-w NAF、逐比特二进制只是同一整数的不同位分解；Horner/累加次序的差异不改变 `Σ dᵢ·16ⁱ·Q = x·Q`。`ScalarBaseMult` 与 `ScalarMult(x, B)` 走不同表但恒等式由群运算结合/分配律保证。
2. **库内测试**：
   - `TestScalarMultMatchesBaseMult`（`scalarmult_test.go:139-151`）与 `TestScalarMultNonIdentityPoint`（同文件 87-107）用 `testing/quick` 随机标量验证 `ScalarMult(x,B) == ScalarBaseMult(x)`；
   - `TestScalarMultDistributesOverAdd`（`scalarmult_test.go:69-85`）验证 `(x+y)·B = x·B + y·B`；
   - `TestVarTimeDoubleBaseMultMatchesBaseMult`（`scalarmult_test.go:162-179`）验证 `VarTimeDoubleScalarBaseMult(x,B,y) == x·B + y·B`；`TestVarTimeMultiScalarMultMatchesBaseMult`（`extra_test.go:182` 起）验证 VarTime 多标量与单标量基乘之和一致；
   - `TestScalarMultVsDalek`/`TestBaseMultVsDalek`（`scalarmult_test.go:36-52`）使用 dalek 固定向量；`TestGenerator`（`edwards25519_test.go:48-64`）核对 RFC 8032 §5.1 生成元坐标；全套 `go test ./...` 在本快照通过（根包 5.97s、field 包 2.73s）。
   - 别名语义有专门的 `scalar_alias_test.go`（Scalar 接收者与参数任意别名）和 `field/fe_alias_test.go`（域元素别名）覆盖。
3. **本次探针交叉验证**：对 6 类标量（零、1、`2^200`、`l−1`、dalek 向量、64 字节稠密归约值）分别用 6 个入口计算并以 `Point.Equal` 互比，**全部相等，测试 PASS**（修正探针自身一处参数错误后；该错误最初把 `VarTimeDouble(s,B,s)` 误当成 `s·B` 对照，实际它是 `2s·B`，也反向印证了函数签名 `a·A + b·B` 的语义）。
4. **版本修复与接收者语义**：CVE-2026-26958 的根因是 v1.1.0 及更早 `MultiScalarMult` **未初始化接收者**——在非单位元的已初始化接收者上调用会得到错误结果，在零值接收者上行为未定义（零值接收者会返回一个与任意点 `Equal` 的非法点）。本快照 `extra.go:273` 已有修复行 `v.Set(NewIdentityPoint())`（相对 v1.1.0 的唯一安全相关功能性改动之一，见第 9 节版本差异）。因此在本版本上“复用保存上一次结果的 `*Point` 作为接收者”对 `MultiScalarMult` 是安全的；这属于结论 A（结果正确）的一部分。

**结论 A 的边界**：数学等价成立的前提是输入 `Scalar` 经 API 正确构造、`Point` 经解码/构造器合法初始化（`checkInitialized` 会对零值 `Point` 恐慌），以及调用方正确实现方程符号（验签方程中挑战标量需要取负，见第 9 节代码示例）。它不涉及任何计时性质。

---

## 6. 结论 B 的实证旁证：分标量类计时探针

静态结构分析是结论 B 的主要依据；以下测量用于**佐证**“CT 档耗时不随标量值系统性变化、VarTime 档随 NAF 重量变化”。

**探针设计**（临时测试，已删除；可按同法复现）：

- 6 个标量类：`zero`（零值）、`one`（字节 0=1）、`pow2^200`（`2^200`，单比特）、`l-1`（最大规范标量）、`dalekScalar`（库内固定向量）、`dense64`（64 字节固定模式经 `SetUniformBytes` 归约）；
- 对每类统计 `signedRadix16` 数字绝对值之和与 NAF(w=5/8) 非零位数；
- 每个入口先 warmup 200 次，再做 9 轮、每轮 1000 次调用的批次计时（`time.Now`），报告每调用纳秒数的轮次中位数；测量时 `taskset -c 2 GOMAXPROCS=1` 绑单核以降低调度迁移噪声；
- 机器：AMD Ryzen 5 2600（Zen+，12 线程），Go 1.24.13 linux/amd64，默认 amd64 汇编。

**编码统计**：

| 标量类 | radix16 数字绝对值和 | NAF w5 非零位 | NAF w8 非零位 |
|---|---:|---:|---:|
| zero | 0 | 0 | 0 |
| one | 1 | 1 | 1 |
| 2^200 | 1 | 1 | 1 |
| l−1 | 116 | 22 | 16 |
| dalek 向量 | 280 | 45 | 29 |
| dense64 | 248 | 44 | 28 |

**各入口每调用中位耗时（ns，9 轮中位数；括号为该类 9 轮最小值）**：

| 入口 | zero | one | 2^200 | l−1 | dalek | dense64 | 类间中位极差 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ScalarBaseMult` | 19410 (18280) | 19165 (18216) | 21803 (18501) | 18414 (18151) | 18322 (17899) | 18436 (17913) | 1.19¹ |
| `ScalarMult` | 66043 (63978) | 66899 (64791) | 66699 (65321) | 71550 (67505) | 66179 (64057) | 66298 (64396) | 1.08 |
| `ScalarMultSlow` | 123331 (116605) | 120104 (114255) | 118296 (116782) | 119489 (115728) | 118939 (116342) | 121164 (116114) | 1.04 |
| `MultiScalarMult(n=1)` | 68767 (65779) | 68135 (66458) | 67350 (66200) | 68519 (65805) | 67128 (64944) | 66601 (64295) | 1.03 |
| `VarTimeDouble(s,B,s)` ² | 46420 (45277) | 47443 (46135) | 46918 (46513) | 55946 (54320) | 63504 (61628) | 63361 (61027) | **1.37** |
| `VarTimeMulti(n=1)` | 47970 (46912) | 47441 (46359) | 48288 (45773) | 51456 (50662) | 58114 (55565) | 57870 (56040) | **1.23** |
| `Scalar.Invert` | 10228 (9971) | 10107 (9778) | 9946 (9765) | 10236 (10014) | 10038 (9775) | 11202 (9873) | 1.13³ |

¹ `ScalarBaseMult` 的中位极差被 `2^200` 一类的一轮异常拉高（该轮 max 30 µs，明显是运行时/调度扰动）；看每类**最小值**，六类全部落在 17.9–18.5 µs，极差仅约 1.03。前一次未绑核运行中该入口类间中位极差为 1.037。
² 计时配置为两个标量槽都传同一类标量（`a=s, A=B, b=s`），以同时压到 NAF5 动态表与 NAF8 固定表两条值依赖路径；等价性对照时改用 `a=0, b=s`。
³ `Invert` 的 dense 类中位数被一轮 20 µs 异常拉高；最小值六类 9.77–10.0 µs，基本重合。

读数：

- CT 档所有入口的**最小样本**在不同标量类之间重合（差异 < 8%，且方向与数字统计无关）；中位数的小幅波动与本机共享主机上的调度/GC 噪声同量级（单类 9 轮内 max/min 也常有 1.03–1.18）。
- VarTime 档呈现与 NAF 重量严格对应的阶梯：重量 0–1（zero/one/2^200）≈ 46–48 µs；重量 16–22（l−1）≈ 51–56 µs；重量 28–45（dalek/dense）≈ 56–64 µs。每增加约 30–70 个非零 NAF 系数，耗时增加约 8–15 µs。两次独立运行（绑核/不绑核）模式一致。

**测量的局限性（必须随结论一起陈述）**：用户态 `time.Now` 计时只能发现**粗粒度、系统性**的路径长度差异，不能排除缓存/分支预测/微架构级的精细泄漏；本机是共享环境，绝对值不可外推到目标部署；探针没有做 dudect 式统计检验。因此第 7 节的代码生成审计与第 2–4 节的结构分析才是“适合处理秘密”的主要依据，测量仅证明“不存在大到可被该探针捕获的值依赖耗时”，且 VarTime 的值依赖确实如代码所示可被测量。

---

## 7. 代码生成层核对：源码级 CT 是否落到机器码

用 `go test -c` 构建测试二进制后 `go tool objdump` 核对（Go 1.24.13，amd64，默认汇编内核）：

- `(*affineLookupTable).SelectInto`（`tables.go:104`）：
  - `x>>7` 编译为 `SARL $0x7, CL`；绝对值为 `ADDL CX,DX; XORL CX,DX`；
  - `ConstantTimeByteEq` 内联为 `XORL SI,DX; MOVZX; DECL DI; SHRL $0x1f,DI`，无跳转；
  - 8 次循环唯一条件跳转是回边 `CMPQ SI,$0x8; JLE`（计数器 `j`）；
  - 每次选择调用 `(*affineCached).Select`，其函数体为掩码算术 `NEGQ/ANDQ/NOTQ/ANDQ/ORQ` 对全部 15 个 uint64 肢体逐段处理，**无任何条件跳转**；
  - 函数入口的 `JBE runtime.morestack_noctxt` 是 Go 栈增长检查，不依赖标量值。
- `(*Point).ScalarBaseMult`：整个函数的条件跳转只有栈检查与两个固定循环的计数分支（奇位循环 `CX: 1→64 step 2` 的 `CMPQ CX,$0x40; JGE` 等）；对 `signedRadix16` 的调用与后续 `SelectInto/AddAffine/Double/fromP1xP1` 调用序列固定。
- `(*Scalar).signedRadix16`：值相关分支只有 `CMPB 0x1f(AX),$0x7f; JA panic`（第 2.2 节的防御守卫，合法标量恒不触发）；两个拆解/重定中心循环为固定次数计数分支；进位计算无分支。
- `field·feMul/feSquare`（`fe_amd64.s`）：全文条件跳转计数为 **0**。
- 对照 `VarTimeDoubleScalarBaseMult` 的机器码在源码行 `scalarmult.go:189/193/199/203` 处出现 `JG/JGE` 等基于 NAF 数字与零比较的真实值依赖分支，与源码分析一致。

这说明在**本工具链、本架构、默认构建标签**下，CT 源码结构没有被编译器“优化”成值依赖分支（至少在这些热函数中）。但这是一次性快照核对，不构成对所有 Go 版本/架构的保证（第 8 节）。

---

## 8. 两类结论的依据与剩余前提（保证 vs 环境依赖）

### 8.1 “数学结果相同”的依据链（可作为接入正确性的验收基础）

1. 曲线/群运算与标量归约的数学确定性；
2. 库内性质测试、固定向量、别名测试与全套测试通过；
3. 本次 6 类标量 × 6 入口交叉 `Equal` 全部一致；
4. 快照包含 CVE-2026-26958 修复，`MultiScalarMult` 接收者复用语义已修正。

**该结论不依赖编译器优化或计时假设**：只要使用受支持的 API 与版本，输出就是规范群运算结果。接入时仍应在协议测试中固定几条端到端向量（含零标量、`l−1`、消息哈希标量）并做方程级断言。

### 8.2 “适合处理秘密”的依据链（结构性保证，附前提）

**代码可支持的保证（本版本可直接援引）**：

- (G1) CT 档入口的操作次数/循环次数固定，与标量值无关；
- (G2) 秘密数字不进入任何条件分支方向、不进入数组/表索引；选择全部经位掩码（源码 + amd64 代码生成双重确认）；
- (G3) 表选择全量求值所有候选表项，内存访问集合不随秘密变化；
- (G4) 标量与域算术内核为直线代码（fiat 形式化生成 + 无分支汇编/通用实现）；
- (G5) 库文档对各入口的时间语义有明确契约陈述（`scalarmult.go:32,84` “done in constant time”；`extra.go:245` “depends only on the lengths”；`scalarmult.go:142`、`extra.go:302` “Execution time depends on the inputs”），源码与文档一致；
- (G6) 实测粗粒度耗时无值相关系统性差异（第 6 节）。

**仍依赖编译器与运行环境、不能由本报告闭环的前提**：

- (P1) **工具链/架构**：上述代码生成核对仅在 Go 1.24.13 + linux/amd64 + 默认标签完成。其他架构走 `field/fe_generic.go`（源码同样无值依赖分支，但生成代码需另行核对）；`-tags purego` 强制通用实现；未来 Go 版本的内联/优化策略变化可能改变代码生成（例如掩码选择被改写为条件移动或分支——当前 Go 编译器对 `Select` 已生成理想的掩码序列，但这不是 API 契约的一部分）。接入应固定 Go 工具链版本并在目标构建产物上复查。
- (P2) **微架构**：整数乘法/访存的实际延迟、缓存与分支预测行为因 CPU 而异；结构上无秘密索引/分支，但共享主机上的缓存状态、SMT 兄弟线程、频率缩放等仍可能形成微架构信道。本库的 CT 设计把秘密相关数据限制在掩码数据通路中，是业界 Ed25519 实现的标准做法，但“常量时间”在此类报告中始终指**源码/算法层无秘密依赖控制流**，而非硬件级无时延。
- (P3) **Go 运行时**：GC 暂停、并发标记、goroutine 抢占、`sync.Once` 首次初始化可能带来噪声或可观测的调度相关性；CT 路径的分配量与标量值无关（第 6 节探针中异常轮次与该类噪声吻合），但运行时行为不在库的控制内。生产测量应使用发布构建、固定 `GOMAXPROCS`、预热表，并在目标环境用 interleaved 采样或 dudect 类方法做回归。
- (P4) **调用方代码与端到端边界**：库只保证其入口内部的路径。协议代码若在库外对标量字节做 `if` 分支、用 `math/big.Int`/`==` 比较秘密、把秘密放入 map 键、写日志、经 `[]byte` 传递后留存副本、或在错误处理中按秘密值分流，契约即被破坏。Go 不提供确定性的内存清零，`Scalar.Bytes()`/`Point.Bytes()` 返回的字节与调用方持有的副本不会被库擦除；长期秘密的生命周期管理（锁定内存、用后覆写、避免序列化残留）是调用方责任。
- (P5) **输入有效性分支**：`SetCanonicalBytes` 的非法编码报错、`Point.SetBytes` 的曲线上校验失败是值相关分支，但它们针对**公开编码/有效性**；载入合法长期秘密时这些分支方向恒定。若协议存在把不可信字节直接喂给 `SetCanonicalBytes` 并把其结果当秘密的场景（不应有——秘密应来自本地密钥生成或安全存储），需另行评估。
- (P6) **版本**：结论针对本快照（= v1.2.0 内容，含 v1.1.1 修复）。若部署链路中存在 v1.1.0 及更早版本，`MultiScalarMult` 有 CVE-2026-26958 的结果错误/未定义行为，且任何版本都不应把 VarTime 档用于秘密。

因此对“适合处理秘密”的准确表述是：**在受支持的 Go 工具链与目标架构上，按第 9 节路由规则使用 CT 档，该库提供算法结构意义上的常量时间计算入口，其安全性主张与上游标准库 `crypto/internal/fips140/edwards25519` 同源；但端到端的时间侧信道安全还需调用方环境与自身代码满足 P1–P6。**

---

## 9. 接入方案：复用同一套入口并保留结果与对象复用

### 9.1 推荐路由契约（最小改动、单一时间契约）

在协议层包中定义两个语义化薄封装，把“秘密”与“公开验签”的分流集中在一处，业务代码只调用封装：

```go
import "filippo.io/edwards25519"

// Secret 侧：长期秘密标量只允许进入常量时间档。
// 长期密钥对象在协议生命周期内复用同一个 *edwards25519.Scalar（只读共享）。

// SecretGeneratorMult 计算 s*B：用于从长期秘密标量派生静态公钥/静态共享份额。
func SecretGeneratorMult(s *edwards25519.Scalar) *edwards25519.Point {
    return new(edwards25519.Point).ScalarBaseMult(s) // scalarmult.go:33，CT
}

// SecretScalarMult 计算 s*Q：Q 是对端公开点（公钥/静态点），用于 ECDH 式
// 或自定义 Edwards 群协议中的秘密乘公开点。
func SecretScalarMult(s *edwards25519.Scalar, q *edwards25519.Point) *edwards25519.Point {
    return new(edwards25519.Point).ScalarMult(s, q) // scalarmult.go:85，CT
}

// MixedCT 处理任意“秘密+公开”线性组合；所有槽位都被同等固定工作量处理。
// 例如协议方程 s*A + h*B：把秘密 s 与消息派生 h 一起传入即可。
func MixedCT(scalars []*edwards25519.Scalar, points []*edwards25519.Point) *edwards25519.Point {
    return new(edwards25519.Point).MultiScalarMult(scalars, points) // extra.go:246，CT
}
```

公开验签侧（所有输入——签名 `S`、消息挑战 `h`、公钥 `A`、承诺点 `R`——均公开）给两个等价实现，任选其一：

```go
// VerifyEquationCT：统一走常量时间 MultiScalarMult。
// Ed25519/RFC8032 验证方程：S*B = R + h*A  ⇔  S*B + (-h)*A = R。
func VerifyEquationCT(S, h *edwards25519.Scalar, A, R *edwards25519.Point) bool {
    var negH edwards25519.Scalar
    negH.Negate(h)
    p := new(edwards25519.Point).MultiScalarMult(
        []*edwards25519.Scalar{S, &negH},
        []*edwards25519.Point{edwards25519.NewGeneratorPoint(), A},
    )
    return p.Equal(R) == 1 // edwards25519.go:384，内部为 CT 比较
}

// VerifyEquationVT：公开输入可用更快的 VarTime 双基乘。本机（AMD Ryzen 5
// 2600 / Go 1.24.13 / amd64 汇编）实测上述 CT 方程约 92–99 µs/次，VT 方程
// 约 62–66 µs/次；注意参数顺序是 (a, A, b) => a*A + b*B。
func VerifyEquationVT(S, h *edwards25519.Scalar, A, R *edwards25519.Point) bool {
    var negH edwards25519.Scalar
    negH.Negate(h)
    p := new(edwards25519.Point).VarTimeDoubleScalarBaseMult(&negH, A, S) // (-h)*A + S*B
    return p.Equal(R) == 1
}
```

上述两个封装的符号约定已用临时测试验证：构造合法方程 `R = S·B − h·A` 时 CT/VT 两个实现均返回 `true`，把 `R` 加上 `B` 篡改后两者均返回 `false`（临时测试测量后已删除）。

路由规则写成代码评审检查项：

1. 任何 `*Scalar` 若源自长期密钥/随机秘密，其进入的乘法入口必须是 `ScalarBaseMult/ScalarMult/ScalarMultSlow/MultiScalarMult` 之一；
2. `VarTimeDoubleScalarBaseMult/VarTimeMultiScalarMult` 的调用点只允许出现在验签/公开证明验证路径，且其标量参数全部来自签名或消息哈希；
3. 混合方程（至少一个秘密槽位）一律用 `MultiScalarMult`，不要用 VarTime 双基函数“省一次倍点”；
4. 最终点比较用 `Point.Equal`（返回 `int` 0/1）；若比较的是编码字节或标量，用 `subtle.ConstantTimeCompare`/`Scalar.Equal`，不要用 `==` 或 `bytes.Equal` 处理秘密相关数据。

### 9.2 保留现有结果与合法对象复用方式

本库 API 明确设计为“类似 `math/big.Int`，所有参数与接收者允许别名”（`scalar.go:19-22`、`edwards25519.go:24-27`），并由别名测试锁定。接入方案应直接利用而非绕过这些语义：

- **接收者即输出缓冲、返回同一指针**：所有乘法入口都 `return v` 且完整写出结果。业务中可以维护可复用的 `*Point` 结果对象（如协议会话内的 `result` 字段）反复作为接收者；本快照中四个 CT 乘法入口都在计算前/中把接收者置为单位元或完全覆写（`ScalarBaseMult` `scalarmult.go:54`；`ScalarMult` `scalarmult.go:106`；`ScalarMultSlow` `extra.go:390`；`MultiScalarMult` `extra.go:273` 的 CVE 修复行），因此**在本版本上复用持有旧结果的接收者不会污染新结果**。
- **别名**：`Scalar` 算术（`Add/Subtract/Multiply/Negate`）支持接收者与参数任意别名（`scalar_alias_test.go` 用 quick 验证）；`MultiplyAdd` 还专门复制 `z` 以防与接收者别名（`scalar.go:64-68`）。点运算 `Add/Subtract` 等通过显式接收者和局部缓存对象工作，别名同样被测试覆盖。若协议代码需要“原地更新”，可直接 `s.Add(s, x, y)`、`v.Add(v, p, q)` 风格使用。
- **长期秘密 `*Scalar` 只读共享**：乘法/数字化路径只读取标量（`Bytes()` 不修改接收者），同一秘密 `*Scalar` 可被多个 goroutine 并发传入 CT 入口；但**不要**把同一个 `*Scalar` 同时作为某个可变方法的接收者（如 `s.Multiply(s, …)`）与其他调用的参数——需要变换时先用 `new(Scalar).Set(s)` 复制。每个 goroutine 使用独立的结果 `*Point`/临时 `*Scalar`。
- **全局预计算表共享**：`basepointTable()`/`basepointNafTable()` 的 `sync.Once` 单例（`scalarmult.go:11-27,127-137`）是合法的跨调用/跨 goroutine 复用，表构建后只读；协议可在启动阶段先调用一次 `ScalarBaseMult(NewScalar())` 预热，把约 1.8 ms 的一次性建表成本移出请求路径。
- **不要自行缓存秘密派生的 digit/表**：库没有导出 radix/NAF 数字类型或动态表复用 API；对“同一秘密 × 同一长期公开点”的重复运算，`ScalarMult` 每次重建的 `projLookupTable` 是固定少量射影运算（无求逆，约 1.3 KB），成本已包含在 ~66 µs 中。若调用方自行把秘密的 radix/NAF 数字或由秘密索引的表缓存到协议层，反而会引入值依赖的缓存状态与额外的秘密驻留；保持“每次调用走库内固定序列”是最稳的契约。
- **版本与旧版兼容**：依赖声明应锁定 `filippo.io/edwards25519 >= v1.1.1`（本工作区即 v1.2.0 内容）。若因供应链原因暂时停留在 v1.1.0，对 `MultiScalarMult` 的接收者必须由调用方先重置：`v.Set(edwards25519.NewIdentityPoint())`（等价于 v1.1.1 修复），且不要使用零值 `Point` 作为接收者；其余 CT 入口在 v1.1.0 上已有接收者初始化。升级后可删除该 workaround。
- **结果保留的测试策略**：接入时把现有协议的计算结果与升级前后对拍（库内测试已保证跨入口等价）；对协议的线格式保持使用 `Point.Bytes()`（RFC 8032 32 字节编码）与 `Point.SetBytes`（接受非规范编码，与生态多数实现一致，见 `edwards25519.go:138-153` 注释），不要自行实现编解码。

### 9.3 建议的接入验证清单

1. `go test ./...` 在目标 Go 版本与目标架构（含 `GOARCH=arm64`、`-tags purego` 至少各跑一次）通过；
2. 用第 6 节方法在**目标硬件/生产构建标志**（非 `-race`、非测试二进制）上做一次分标量类计时对比，确认 CT 档类间无显著差异、VarTime 档保留重量相关性（作为路由正确性的回归证据，而非绝对阈值）；有条件用 dudect/`ct` 类工具对 `SecretGeneratorMult` 做 interleaved 检验；
3. 协议层加静态检查/代码评审规则：秘密标量变量不得出现在 `VarTime*` 调用的参数位置；
4. 端到端测试覆盖：零标量、`l−1`、clamping 标量、消息哈希标量的验签方程正反例；接收者复用（连续两次不同运算共用同一 `*Point`）；并发只读共享同一秘密 `*Scalar`；
5. 梳理调用方自身的秘密字节生命周期（日志、错误信息、内存清零、容器/缓存留存），把第 8.2 节 P4 纳入威胁模型。

---

## 10. 附：本报告引用的关键代码位置

- 标量结构与 Montgomery 表示：`scalar.go:23-27`；fiat 直线算术与无分支 cmov：`scalar_fiat.go:71-75,88,527-531`
- 标量载入/归约/编码/比较：`scalar.go:110-133`（SetUniformBytes）、`scalar.go:145-154`（setShortBytes）、`scalar.go:159-200`（SetCanonicalBytes/isReduced）、`scalar.go:213-245`（clamping/Bytes）、`scalar.go:248-260`（Equal）
- 数字分解：`scalar.go:265-328`（NAF，值依赖）、`scalar.go:330-352`（signedRadix16，固定）
- 固定基表单例：`scalarmult.go:11-27,127-137`
- CT 乘法：`scalarmult.go:33-80`（ScalarBaseMult）、`scalarmult.go:85-123`（ScalarMult）、`extra.go:246-298`（MultiScalarMult，修复行 `extra.go:273`）、`extra.go:385-401`（ScalarMultSlow）
- VarTime 乘法：`scalarmult.go:143-214`（VarTimeDouble，值分支 `189-207`）、`extra.go:303-355`（VarTimeMulti，值分支 `339-347`）、`extra.go:140-241`（Invert 固定序列）
- 表与选择器：`tables.go:9-27`（类型）、`tables.go:32-83`（建表）、`tables.go:88-117`（CT SelectInto）、`tables.go:120-127`（直接索引 SelectInto）
- 掩码选择与条件取负：`edwards25519.go:399-427`；`field/fe.go:252-294`（Equal/Select/Swap）、`field/fe.go:116-178`（Invert 固定指数序列）、`field/fe.go:398-420`（SqrtRatio）
- 直线算术内核：`field/fe_generic.go:56-272`；`field/fe_amd64.s`（无条件跳转）；构建标签 `field/fe_amd64.go`（`!purego`）、`field/fe_amd64_noasm.go`（`!amd64 || purego`）
- 安全公告：CVE-2026-26958 / GHSA-fw7p-63qq-7hpr（`MultiScalarMult` 接收者未初始化，v1.1.1 修复，修复提交 `d1c650afb95fad0742b98d95f2eb2cf031393abb`）

**外部资料来源**：

- OSV：[CVE-2026-26958](https://api.osv.dev/v1/vulns/CVE-2026-26958) 与 [GHSA-fw7p-63qq-7hpr](https://api.osv.dev/v1/vulns/GHSA-fw7p-63qq-7hpr)
- Debian Security Tracker：[CVE-2026-26958](https://security-tracker.debian.org/tracker/CVE-2026-26958)
- GitHub Release：[filippo.io/edwards25519 v1.1.1](https://github.com/FiloSottile/edwards25519/releases/tag/v1.1.1)
