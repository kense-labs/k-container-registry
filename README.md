# k-container-registry

K0963 · 镜像仓库协议 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

支持 Registry v2 对象读取、hosts.toml 同步、Spegel 分布式镜像路由，并新增面向 go-libp2p 的 Multiaddr 编解码（/ip4/tcp|udp/quic-v1/p2p 与 /dns4）及私网 PSK v1（/key/swarm/psk/1.0.0/base16）32 字节密钥与全零弱密钥拒绝。

## 使用与验证

在消费项目运行 `k add kense-labs/k-container-registry` 和 `k lock`，然后在源码中使用 `import container_registry;`。

[实现](container_registry.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

保留原 1620 项判据，新增 32 项 Multiaddr 编解码判据及 32 项 libp2p PSK v1 编解码与弱密钥判据，共 1684 项。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
