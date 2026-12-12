# 有限域契约验证

- 实现提交 `5a75ad3b2cc6dd4a4e5ff640d936e4bf86ba8ccb`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为接管已连接套接字，使用 HTTP/1.1 GET 获取 Registry v2 blob，要求 Content-Length、HTTP 200 和期望大小，核对可选摘要头与实际 SHA-256 后才交付，失败关闭连接并保留输出。上限 64 MiB，未实现 TLS、认证、重定向、分块传输、镜像启动或层解包。
- [独立判据及枚举](model.k) 生成 1100 个观察值，期望为真的有 10 个，为假的有 1090 个。
- 输入边界为长度 0–9 字节、声明大小 0–10、十个独立 hashlib 摘要组合，检查成功内容与失败不交付。另用本机回环核对路径、404、错误摘要头、同长度篡改、超限、超时、非法仓库名、关闭和重放。
- 契约文件 SHA-256 为 `667fd202aab6dda3c46132075b844bd0c0845ef9642832ffcdd43a8271d0b78b`。

## 结果

```text
states: 2199 generated, 1100 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1099 Evaluate=1099
VERDICT: PASS
states: 2201 generated, 1101 distinct, 0 left on queue, depth 2
actions (times enabled): Done=1100 Evaluate=1100
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `hash[..] != digest[7..]` 改为 `hash[..] == digest[7..]` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
