# Edwards25519 点诊断隔离分析

日期：2026-12-04  
分析对象：`filippo.io/edwards25519`（本工作区 HEAD `b182a65`，含 `extra.go` 扩展）  
分析范围：扩展坐标导出/导入、`Point` 内部表示、相等性与编码函数；用独立探针程序在包外验证实际行为。

---

## 1. 结论摘要

1. **诊断视图与原点之间存在值级隔离，但没有来源绑定（provenance binding）。**  
   `ExtendedCoordinates` 返回四个 `*field.Element`，是每次调用新分配的**副本**，诊断模块可任意改写而不影响原点；导入失败时接收者保持原状。但导入成功时，`SetExtendedCoordinates` 只做曲线方程校验，不检查“写回材料是否来自刚才导出的快照”，也不检查材料是否退化。因此隔离子句（“诊断模块修改自己的副本不影响内部状态”）成立；溯源子句（“能确认写回的就是导出那份”）不成立。

2. **校验强度不足：`isOnCurve` 接受退化坐标。**  
   形如 `(p:p:p:p)`（各分量“数值为零”但 limb 非零）能通过校验并被写入，产生一个 `Equal` 对所有点都返回 1、`Bytes()` 输出全零字节的对象；其规范化编码解码后是 4 阶点，而不是原点。全 limb 为零的 `(0:0:0:0)` 也会被接受，随后一切操作触发 `checkInitialized` 的哨兵 panic。

3. **扩展坐标不是稳定的证据标识。** 同一个点有多种合法表示：射影缩放、未归约 limb、不同运算历史（`Add` 与 `Double`、`ScalarBaseMult` 与 `Set`）、线上非规范编码。实测这些表示的原生坐标逐字节不同，但 `Bytes()`（规范编码）一致。因此**原始扩展坐标（及其摘要）只能作为调试材料，不能作为跨会话/跨实现的证据比较键**。

4. **规范公钥编码（`Point.Bytes()`）适合承担公开审计证据，但有边界。** 它对同一数学点稳定、跨实现可比；但 `SetBytes` 宽松接受非规范线上编码且不保留线上原字节（y=p+1 → 恒等点；x=0 且符号位=1 → 恒等点），`BytesMontgomery` 对 P 与 −P 同值（不可作对端身份）。审计必须同时保留**入口线字节**与**出口规范字节**，并记录低阶/余因子处理。

5. **“无效诊断材料回写时保持原状态”只在被拒绝的路径上成立。** 实测：曲线方程不成立 → 返回错误且接收者不变；`nil` 参数 → 写前 panic、接收者不变。但“曲线方程成立却退化”的材料会被**接受**并覆盖原点；合法的不同点（如 −G）也会被**静默**覆盖。原状态保证需要调用方增加规范字节快照比对，且不能依赖 `Equal`。

---

## 2. 实际代码路径

### 2.1 内部表示

`edwards25519.go:29-37`：

```go
type Point struct {
	_ incomparable            // 禁止 == / map key，因为等价点可有不同 Go 值
	x, y, z, t field.Element  // 扩展坐标，x=X/Z, y=Y/Z, xy=T/Z
}
```

- `Point` 刻意不可比较（`incomparable [0]func()`，`edwards25519.go:39`）。
- `field.Element` 却是**可比较的结构体**（5 个 `uint64` limb，`field/fe.go:31-38`），但相等性语义按值模 p；同一值可有不同 limb 表示。
- `checkInitialized`（`edwards25519.go:41-47`）以“`x` 与 `y` 均等于 `field.Element{}`”判定未初始化，直接 panic：

```go
func checkInitialized(points ...*Point) {
	for _, p := range points {
		if p.x == (field.Element{}) && p.y == (field.Element{}) {
			panic("edwards25519: use of uninitialized Point")
		}
	}
}
```

这是一个**表示层哨兵**，不是数学有效性判定：零值 limb 会被拦截，但“数值为零、limb 非零”的表示会绕过它。

### 2.2 导出（`extra.go:17-35`）

```go
func (v *Point) ExtendedCoordinates() (X, Y, Z, T *field.Element) {
	var e [4]field.Element
	X, Y, Z, T = v.extendedCoordinates(&e)
	return
}

func (v *Point) extendedCoordinates(e *[4]field.Element) (X, Y, Z, T *field.Element) {
	checkInitialized(v)
	X = e[0].Set(&v.x)   // 逐值复制
	Y = e[1].Set(&v.y)
	Z = e[2].Set(&v.z)
	T = e[3].Set(&v.t)
	return
}
```

要点：
- 每次调用分配新的 `[4]field.Element`（逃逸到堆），四个返回值指向**调用方私有副本**；两次调用互不共享（实测成立）。
- 导出时**不做归约**：`field.Element.Set` 只是结构体复制，因此导出的 limb 可能代表大于 p 的值（例如导入时未归约的输入）。`Bytes()` 会在输出时归约，所以“坐标的 `Bytes()` 看起来规范”并不代表“内部 limb 已归约”。
- 未初始化点导出会 panic，无法以错误值返回。

### 2.3 导入（`extra.go:37-74`）

```go
func (v *Point) SetExtendedCoordinates(X, Y, Z, T *field.Element) (*Point, error) {
	if !isOnCurve(X, Y, Z, T) {
		return nil, errors.New("edwards25519: invalid point coordinates")
	}
	v.x.Set(X); v.y.Set(Y); v.z.Set(Z); v.t.Set(T)
	return v, nil
}

func isOnCurve(X, Y, Z, T *field.Element) bool {
	// -X² + Y² = Z² + dT²
	// XY = TZ
	...
}
```

要点：
- 校验只覆盖两条扩展坐标方程，**不检查 `Z ≠ 0`**、不检查坐标是否全零值、不检查阶/低阶。
- 校验通过后逐字段 `Set`，**不归约、不规范化**，也不保留任何“来源”信息（谁导出、哪次快照、是否被诊断模块改过）。
- 失败路径在写之前返回；`nil` 参数在 `isOnCurve` 解引用时 panic，仍发生在写之前。

### 2.4 规范化与相等性

- `Point.Bytes()`（`edwards25519.go:114-134`）：`Invert(Z)` 后输出 `y = Y/Z` 与 `x` 的符号位，固定 32 字节、按 RFC 8032 规范。**对同一数学点稳定**，与内部表示无关。
- `Point.SetBytes()`（`edwards25519.go:145-187`）：文档明确接受非规范编码（未归约的域元素、x=0 且符号位置位），解码后内部坐标被规范化到该点的某个代表，**线上原字节不保存**。
- `Point.Equal()`（`edwards25519.go:384-394`）：交叉相乘比较射影等价，对正常点可靠；但对 2.3 的退化接受产物会退化为“恒真”（见 §4.2）。
- `Point.BytesMontgomery()`（`extra.go:89-115`）：只编码 u 坐标，P 与 −P 同值；文档也明确无逆运算。

---

## 3. 可变状态隔离判定

| 通道 | 实测行为 | 隔离结论 |
|---|---|---|
| 导出后诊断模块改写 `X/Y/Z/T` | 原点 `Bytes()` 不变；两次导出的缓冲区互不影响 | **隔离成立**（值复制） |
| 导出后原点被 `Set/Add/...` 改变 | 已导出的快照内容不变 | **隔离成立**（快照是独立副本） |
| 导入失败（曲线方程不成立） | 返回 `"edwards25519: invalid point coordinates"`，接收者字节不变 | **原状态保持**（写前返回） |
| 导入 `nil` 参数 | 解引用 panic，接收者字节不变 | **原状态保持**（写前 panic） |
| 导入“方程成立但退化”材料 | 接受；覆盖原点；此后可能 panic 或恒真 | **隔离/保证均失效** |
| 导入合法但不同的点（如 −G） | 接受；静默替换原点 | **语义隔离失效**（无来源绑定，无错误） |
| 导入同一点的不同射影表示 | 接受；规范字节/`Equal` 不变，但原生坐标被替换 | 语义等价，但**证据层不可见** |
| 原点未初始化时导出 | panic | 需调用方 recover/前置校验 |

**判定**：内存安全意义上的隔离是成立的（没有共享可变状态，原点不会被导出指针写坏）。但“诊断视图”与“内部状态”之间缺少**来源绑定**与**语义相等性证明**：一次成功的回写可能是等价重表示、另一合法点、甚至退化伪造，三种情况在接收端都表现为 `(nil error)`，调用方无法区分。

---

## 4. 坐标表示变化对证据比较的影响

### 4.1 同一数学点、不同表示

在包外探针中构造并比较（`Bytes()` 为规范编码，`raw` 为导出的四个 `field.Element`）：

| 构造方式 | 规范 `Bytes()` | 原生坐标逐字段比较 | 说明 |
|---|---|---|---|
| `G` 与 `1*G`（`ScalarBaseMult(1)`） | 相同 | **不同** | 标量乘的运算历史改变射影代表 |
| `2G` via `Add(G,G)` 与 `Double(G)` | 相同 | **不同** | 加法链与倍点链产生不同 (X:Y:Z:T) |
| `G` 与射影缩放 `(2X:2Y:2Z:2T)` | 相同 | **不同** | 合法导入，`Equal=1` |
| `G` 与导入后再次导出（未归约 limb） | 相同 | 可能不同 | limb 表示未被规范化 |
| 线上 `y=p+1` 解码 vs 恒等点 | 相同（`01 00…`） | 相同（该路径归约） | 线上原字节不可恢复 |
| 恒等点的 `x=0` 符号位=1 编码 | 相同（`01 00…`） | 相同 | 比特被丢弃 |

因此：

- **原始扩展坐标摘要（如对 X‖Y‖Z‖T 做 SHA-256）不能作为证据键**：实测 `G` 与其 2 倍缩放版本的原始摘要不同，但它们是同一点。
- **`Point.Equal` 作为语义比较在正常点上可用，但作为“证据同一性”判定不安全**：它不区分表示、不记录来源，且在退化状态下恒真。
- **`Bytes()` 是唯一对“同一数学点”稳定的包内表示**；跨实现、跨会话可复现，适合作为公开证据锚点。
- **线上字节必须单独留存**：库只保存解码后的坐标，不保存入口编码；非规范入口会折叠（`y=p+1` → 恒等点、`x=0` 符号位置位 → 恒等点）。若审计需要证明“收到的正是这串字节”，必须在入口处另存。

### 4.2 退化接受的实测结果

构造 `pe` 为 32 字节的 `p`（little-endian `ed ff … 7f`），`field.SetBytes` 接受且不归约；`(pe,pe,pe,pe)`：

- `SetExtendedCoordinates` 返回 `nil` 错误，写入成功；
- `Point.Equal(v, G) == 1` 且 `Point.Equal(v, identity) == 1`（对所有点恒真）；
- `v.Bytes()` 返回 `00 00 … 00`；
- 该全零编码再经 `SetBytes` 解码，得到 4 阶点（`2Q ≠ identity`，`4Q = identity`），**不是**被写入时的“零值哨兵”语义。

对比：`(0:0:0:0)`（`field.Zero()` 的零 limb）也被校验接受，但随后任何 `Equal/Bytes/Add` 都触发 `use of uninitialized Point` panic。

结论：**校验方程是“必要不充分”条件**。`isOnCurve` 对 `Z=0` 的射影退化元组给出了数学上成立的等式（两侧都为零），于是把一个不可解释的对象放进 `Point`。这对诊断材料意味着：**一份能通过导入的材料，不能据此认定它代表一个良构点**；而一份被拒绝的材料，才存在“原状态保持”的保证。

### 4.3 对证据比较的具体建议

1. 证据键使用 **`Bytes()` 的规范编码**，不要使用原生坐标、原生坐标拼接摘要、`field.Element` 的 `==` 或 `Point.Equal`。
2. 入口线上字节与出口规范字节**成对记录**：`wire_in`（收到的 32 字节原样）+ `bytes_out`（解码后再编码的规范值）+ 解码是否非规范（可用 `wire_in != bytes_out` 判定，但它只能证明“发生过折叠”，不能证明折叠方向）。
3. 若需要证明“写回材料未被篡改”，不要把来源托付给坐标本身；应由诊断模块随快照携带**不透明令牌/摘要**（例如导出时对四个原始 `field.Element` 的结构快照做域内绑定，或由调用方保存 `Bytes()` 和导入前的 `Bytes()` 对照），并在回写后重新校验。
4. 任何比较都不要对 `field.Element` 结构体做 `==`：这既是表示敏感的，也不是常量时间（Go 结构比较会短路）。
5. 低阶/余因子信息必须随证据记录：`SetExtendedCoordinates` 接受恒等点、4 阶点等小阶点；`BytesMontgomery` 对 P/−P 不可区分，**不能作为稳定对端身份**。

---

## 5. 无效诊断材料回写时的原状态保证

代码承诺（`extra.go:40-42`）：坐标无效或不代表曲线上的点时返回错误且接收者不变。实际分档如下：

| 回写材料 | 结果 | 原点状态 |
|---|---|---|
| 曲线方程不成立（如 `(0:1:0:0)`、`(0:1:1:1)`、`(−X,−Y,Z,T)` 之外的错误组合） | `invalid point coordinates` | **逐字段不变**（写前返回；实测 `Bytes()` 一致） |
| `nil` 坐标指针 | runtime panic | **写前 panic，不变** |
| 全零 limb `(0:0:0:0)` | 接受（`err=nil`） | 被覆盖为“哨兵碰撞”状态；后续操作 panic |
| 数值为零、limb 非零 `(p:p:p:p)` | 接受 | 被覆盖；`Equal` 恒真、`Bytes()` 为 4 阶点编码 |
| 合法但不同的点（如 `−G` 覆盖 `G`） | 接受 | **静默替换**；无任何错误或告警 |
| 同一点的不同射影表示 | 接受 | 语义相同、原生坐标被替换；若原点是退化对象，可能无法用 `Bytes()` 区分 |
| 与原点规范字节相同的退化材料 | 接受 | **不可事后检测**：`Bytes()` 与 `Equal` 都可能一致 |

因此，“原状态保证”应精确表述为：

> **仅当 `isOnCurve` 拒绝，或参数解引用失败时，接收者保持原字节不变；一旦校验通过，接收者被无条件覆盖，且不保证新状态与原状态在语义上可区分、可检测或可回滚。**

要把保证提升到“无论是否接受都可验证”，调用方必须：

1. 回写前保存原点 `Bytes()`（规范）与可选的原始坐标快照；
2. 回写后重新读取并比较 `Bytes()`，并在 `Equal` 仅用于正常点时使用（退化对象会使 `Equal` 恒真）；
3. 要求诊断模块返回完整快照元数据（导出调用、操作、版本、是否归约、`Z≠0` 证明），而不是裸坐标；
4. 在 `SetExtendedCoordinates` 之外增加 `Z != 0` 与“非全零值”前置拒绝，或至少在调用侧包装一个 `validateDiagnosticTuple`。

---

## 6. 审计责任划分

### 6.1 原始内部表示（扩展坐标 X:Y:Z:T）

适合承担：

- 内部调试、运算中间态复现、回归定位（配合具体操作序列）；
- 证明“某个具体库实例在某次运算后的内部状态”。

不适合承担：

- 对端身份、公钥、跨实现证据键、公开审计结论；
- 任何需要稳定字节的比较（表示非唯一，且可被合法重写）。

使用约束：

- 视为**私有/诊断材料**，默认不公开；公开前必须脱敏（尤其涉及标量乘中间态时，坐标可能泄露结构化信息）；
- 必须附带**来源信封**：库版本、导出调用点、原点规范 `Bytes()`、操作历史、是否归约、`Z` 是否为零、是否低阶；
- 不应与“规范公钥”混用同一字段。

### 6.2 规范公钥编码（`Point.Bytes()`）

适合承担：

- 公开审计证据、跨实现/跨会话比对、签名验签上下文中的点标识；
- 对同一数学点的稳定摘要输入（`Bytes()` 的 SHA-256 等）。

边界与限制：

- `Bytes()` 的稳定性只对**已成功构造的良构点**成立；退化接受对象也有 `Bytes()` 输出（全零），需在出口处拒绝；
- 非规范线上编码不保留：`wire_in` 与 `bytes_out` 必须分开记录，否则无法证明入口字节；
- 不编码阶信息：低阶点与恒等点都有合法编码，`Bytes()` 相同不代表对端身份安全；余因子清理（`MultByCofactor`）与否必须写入证据元数据；
- `BytesMontgomery` 不能当身份（P/−P 同值），只能作为“曲线对应”的诊断字段。

### 6.3 建议的证据信封（示意）

```text
snapshot_id        // 不透明随机标识，绑定导出调用
library_version    // 例如 v1.1.1 / commit
source             // 导出点来自哪个操作/哪次请求
wire_in            // 入口 32 字节原样（若来自网络）
canonical_out      // Point.Bytes() 的规范 32 字节
raw_coords_digest  // 可选：仅诊断，不对公开证据负责
z_nonzero          // 布尔
reduced            // 内部 limb 是否已归约（库不提供，需调用方自证）
low_order          // 是否已知小阶；cofactor_cleared 布尔
public_scope       // internal / shareable / public
```

对应关系：**`canonical_out` 承担公开审计；`raw_coords_digest` 承担内部重现；`wire_in` 承担入口完整性；`snapshot_id` 承担来源绑定。** 四者不可互相替代。

---

## 7. 公开边界建议

1. **诊断快照默认私有。** 扩展坐标属于内部表示，公开前需明确声明 `public_scope=internal`，并考虑对原始坐标做脱敏/仅公开摘要。
2. **公开证据只引用规范编码与入口字节**，且注明编解码规则（RFC 8032 规范输出；`SetBytes` 宽松输入）。
3. **退化材料不得进入公开证据集合。** 在导出前校验 `Z ≠ 0`、非全零值；导入返回值必须重新验证（`Bytes()` 再解码并检查点有效性），不能只看 `err == nil`。
4. **不要用 `Equal` 或原生坐标做来源证明。** `Equal` 在退化对象上恒真，原生坐标在合法重表示下变化；来源必须由外部令牌/摘要维持。
5. **跨实现比较以规范编码为准，并声明低阶/余因子策略**；不要用 Montgomery 编码作为对端身份。
6. **回写日志应记录“接受/拒绝”及回写前后 `Bytes()`**，这样即使库本身不提供回滚，审计仍能定位静默替换。

---

## 8. 附：复现实验（包外探针，均已实际运行）

> 以下程序位于临时目录，仅用于验证；分析完成后已删除，不影响仓库。

关键片段与结果：

```go
// 1) 导出是副本
X, Y, Z, T := g.ExtendedCoordinates()
X.One(); Y.One(); Z.One(); T.One()
// → 原点 Bytes() 不变: true

// 2) 失败导入保持原点
before := g.Bytes()
_, err := g.SetExtendedCoordinates(bogus, bogus, bogus, bogus)
// → err = invalid point coordinates; 原点不变: true

// 3) 合法但不同的点静默覆盖
_, err = victim.SetExtendedCoordinates(negX, Y, Z, negT)
// → err = nil; victim 现在等于 -G: true

// 4) 退化元组被接受
z := new(field.Element)            // 零 limb
_, err = p.SetExtendedCoordinates(z, z, z, z)
// → err = nil; 之后 Equal/Bytes panic: use of uninitialized Point

// 5) 数值为零但 limb 非零（p:p:p:p）
pe, _ := new(field.Element).SetBytes(encOfP)  // 不归约
_, err = q.SetExtendedCoordinates(pe, pe, pe, pe)
// → err = nil; Equal(q,G)=1, Equal(q,identity)=1; q.Bytes() = 00…00
//   再解码 00…00 得到 4 阶点（2Q ≠ identity, 4Q = identity）

// 6) 同一点不同历史，规范字节一致、原生坐标不同
added   := new(Point).Add(G, G)
doubled := new(Point).Double(G)
// → Bytes 相同: true；原生 X/Y/Z/T 逐字段相同: false

// 7) 射影缩放
scaled, _ := new(Point).SetExtendedCoordinates(2X, 2Y, 2Z, 2T)
// → err = nil; Equal(G,scaled)=1; Bytes 相同; 原生坐标不同

// 8) Montgomery 非单射
// → BytesMontgomery(G) == BytesMontgomery(-G): true
```

包内测试：`go test ./...` 在本次改动前通过（`edwards25519` 6.1s，`field` 2.8s），说明上述行为不属于既有测试覆盖的失败，而是 API 的现有语义边界。

---

## 9. 局限

- 本报告只分析当前工作区的实现与文档，不评估上游未来版本或调用方（如 FIPS 模块、签名实现）如何使用这些坐标。
- 未对 `isOnCurve` 的常量时间性质做统计测量；结论基于源码结构：校验本身无数据相关分支，但接受/拒绝是单一控制流分支，且 `checkInitialized` 的 panic 会泄露使用状态。**不应把扩展坐标导出/导入用于秘密材料的时间敏感路径**；若需处理秘密，优先使用 `ScalarMult` 等文档声明常量时间的接口，并避免把原始坐标写入日志。
- 退化元组的“恒真 Equal”行为依赖当前 `Equal` 的交叉相乘实现；若上游改为先做有效性检查，结论会变化，需重新验证。
