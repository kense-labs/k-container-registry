# 有限域契约验证

- 实现提交 `ac0fe645d007a1fd4818f85a4e47a0dffa942653`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为接管已连接套接字，使用 HTTP/1.1 GET 获取 Registry v2 blob，要求 Content-Length、HTTP 200 和期望大小，核对可选摘要头与实际 SHA-256 后才交付，失败关闭连接并保留输出。支持 K3s registries.yaml 子集解析、镜像源及双向 TLS 路径配置、受管 hosts.toml 同步。新增面向 spegel-org/spegel 的分布式 OCI 镜像请求解析、:latest 标签过滤、环回源拦截、防代理环路路由决策与有界对等路由表。未实现 libp2p DHT 网络传输。
- [独立判据及枚举](model.k) 生成 1620 个观察值，期望为真的有 302 个，为假的有 1318 个。
- 输入边界为保留原 1524 项 blob 校验、端点归一化与 registries.yaml 判据，新增 32 项 Spegel 请求解析与 :latest 过滤、16 项源站白名单/环回拦截、32 项环路阻断与路由规划及 16 项对等路由表判据，共 1620 项。
- 契约文件 SHA-256 为 `50b4e55772d1d9c20e9be5d457ef7d8ec5ed7c07ce508ff09edd8f53e1b6a21c`。

## 结果

```text
states: 3239 generated, 1620 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1619 Evaluate=1619
VERDICT: PASS
states: 3241 generated, 1621 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1620 Evaluate=1620
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if is_mirror_header { return 2; }` 改为 `    if false && is_mirror_header { return 2; }` 后，第 1580 号观察值出现反例。预期 1，实际 0，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
