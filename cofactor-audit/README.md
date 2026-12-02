# cofactor-audit/

`cofactor-identity-map.md` 的可复算依据。两部分互相独立、结果逐向量一致：

- `algebra.py` — 只用 Python 标准库的精确整数代数复算（曲线方程、群律、
  Tonelli–Shanks 求根、E[8] 枚举、碰撞类、三种判定）。运行：

  ```bash
  python3 -I cofactor-audit/algebra.py | tee cofactor-audit/transcript-python.txt
  ```

- `../cofactor_identity_audit_test.go` — 用本仓库实际的
  `Point.SetBytes` / `MultByCofactor` / `Bytes` / `Equal` / `ScalarMult`
  交叉验证 Python 导出的全部向量，并把关键结论写成断言（129 项检查）。运行：

  ```bash
  go test -run TestCofactorIdentityMapAudit -v . | tee cofactor-audit/transcript-go.txt
  ```

两份 `transcript-*.txt` 是 2026-12-02 在 go1.24.13 linux/amd64、
Python 3.12.3 下的实际运行输出。`openssl prime` 对 p 与 l 的素性检查
结果摘录在报告中。
