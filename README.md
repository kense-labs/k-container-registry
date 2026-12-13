# k-container-registry

K0963 · 镜像仓库协议 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

接管已连接套接字，使用 HTTP/1.1 GET 获取 Registry v2 blob，要求 Content-Length、HTTP 200 和期望大小，核对可选摘要头与实际 SHA-256 后才交付，失败关闭连接并保留输出。支持 K3s registries.yaml 子集解析、镜像源及双向 TLS 路径配置、受管 hosts.toml 同步。新增面向 spegel-org/spegel 的分布式 OCI 镜像请求解析、:latest 标签过滤、环回源拦截、防代理环路路由决策与有界对等路由表。未实现 libp2p DHT 网络传输。

## 使用与验证

在消费项目运行 `k add kense-labs/k-container-registry` 和 `k lock`，然后在源码中使用 `import container_registry;`。

[实现](container_registry.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

保留原 1524 项 blob 校验、端点归一化与 registries.yaml 判据，新增 32 项 Spegel 请求解析与 :latest 过滤、16 项源站白名单/环回拦截、32 项环路阻断与路由规划及 16 项对等路由表判据，共 1620 项。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
