# k-container-registry

K0963 · 镜像仓库协议 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

接管已连接套接字，使用 HTTP/1.1 GET 获取 Registry v2 blob，要求 Content-Length、HTTP 200 和期望大小，核对可选摘要头与实际 SHA-256 后才交付，失败关闭连接并保留输出。上限 64 MiB，未实现 TLS、认证、重定向、分块传输、镜像启动或层解包。 新增 K3s registries.yaml 子集解析、镜像源及双向 TLS 路径配置、受管 hosts.toml 同步。TLS 由 containerd 负责，get_blob 仍限明文。

## 使用与验证

在消费项目运行 `k add kense-labs/k-container-registry` 和 `k lock`，然后在源码中使用 `import container_registry;`。

[实现](container_registry.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

长度 0–9 字节、声明大小 0–10、十个独立 hashlib 摘要组合，检查成功内容与失败不交付。另用本机回环核对路径、404、错误摘要头、同长度篡改、超限、超时、非法仓库名、关闭和重放。 保留 1100 项，新增 7 主机×3 协议×4 路径×2 内嵌状态、16 非法地址、144 个端点信任与重写组合、96 个 YAML 条件。边界 1523、1524。未穷举 YAML 或并发文件系统。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
