# 有限域契约验证

- 实现提交 `9ff271658b89dd2334f1bfe2632357a72623e020`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为支持 Registry v2 对象读取、hosts.toml 同步、Spegel 分布式镜像路由，并新增面向 go-libp2p 的 Multiaddr 编解码（/ip4/tcp|udp/quic-v1/p2p 与 /dns4）及私网 PSK v1（/key/swarm/psk/1.0.0/base16）32 字节密钥与全零弱密钥拒绝。
- [独立判据及枚举](model.k) 生成 1684 个观察值，期望为真的有 320 个，为假的有 1364 个。
- 输入边界为保留原 1620 项判据，新增 32 项 Multiaddr 编解码判据及 32 项 libp2p PSK v1 编解码与弱密钥判据，共 1684 项。
- 契约文件 SHA-256 为 `c192267b701b42689ed1565403dd2c352750475683f9cdd891371f1b3913c0ed`。

## 结果

```text
states: 3367 generated, 1684 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1683 Evaluate=1683
VERDICT: PASS
states: 3369 generated, 1685 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1684 Evaluate=1684
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if all_zero { return false; }` 改为 `    if false && all_zero { return false; }` 后，第 1670 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
