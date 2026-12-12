# 有限域契约验证

- 实现提交 `5df33c0fdf7f5b108c9cd507fb83b3308e003384`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为接管已连接套接字，使用 HTTP/1.1 GET 获取 Registry v2 blob，要求 Content-Length、HTTP 200 和期望大小，核对可选摘要头与实际 SHA-256 后才交付，失败关闭连接并保留输出。上限 64 MiB，未实现 TLS、认证、重定向、分块传输、镜像启动或层解包。 新增 K3s registries.yaml 子集解析、镜像源及双向 TLS 路径配置、受管 hosts.toml 同步。TLS 由 containerd 负责，get_blob 仍限明文。
- [独立判据及枚举](model.k) 生成 1524 个观察值，期望为真的有 250 个，为假的有 1274 个。
- 输入边界为长度 0–9 字节、声明大小 0–10、十个独立 hashlib 摘要组合，检查成功内容与失败不交付。另用本机回环核对路径、404、错误摘要头、同长度篡改、超限、超时、非法仓库名、关闭和重放。 保留 1100 项，新增 7 主机×3 协议×4 路径×2 内嵌状态、16 非法地址、144 个端点信任与重写组合、96 个 YAML 条件。边界 1523、1524。未穷举 YAML 或并发文件系统。
- 契约文件 SHA-256 为 `6d59594d3a3e60d86005307708dfe6825a5d8644c76d2788a73bf364260df8f8`。

## 结果

```text
states: 3047 generated, 1524 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1523 Evaluate=1523
VERDICT: PASS
states: 3049 generated, 1525 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1524 Evaluate=1524
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `!ep.embedded && rules.len > 0` 改为 `rules.len > 0` 后，第 1290 号观察值出现反例。预期 1，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
