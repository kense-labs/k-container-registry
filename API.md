# 镜像仓库协议接口草案

建议导入名为 `container_registry`。以下为讨论用伪签名，未承诺 K ABI。

```text
get_blob(input, options) -> Result
registry_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 镜像或运行参数，首个夹具使用「为镜像仓库协议构造最小有效镜像或运行参数，调用 get_blob。对照组覆盖本地镜像与短生命周期实例」 |
| 成功 | 返回对象状态及事件，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。启动失败后回收临时资源 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |

## 已实现的实验性接口

get_blob 接管一个已连接的明文套接字，读取有 Content-Length 的 Registry v2 对象，成功才追加到输出。协议与大小上限见 verification/contract.json。

### Registry 主机配置

- endpoint(input, embedded, out) 归一化主机、端口、协议和路径。支持 IPv4、带方括号的 IPv6、DNS 名和 docker.io 别名。显式协议限 HTTP 和 HTTPS。环回非 443 端口在未指定协议时使用 HTTP，内嵌镜像源除外。
- render_hosts(origin, mirrors, trust, rules, embedded, no_default, out) 按输入顺序去重，默认端点移到 server，内嵌端点不写 rewrite。Trust 仅保存绝对路径。证书和私钥成对提供，有 TLS 配置的显式 HTTP 镜像端点会被拒绝。no_default 对镜像条目省略 server，不保证运行时的网络隔离。
- hosts_yaml(text, origin, embedded, no_default, out) 选择一个源。sync_yaml(root, text, embedded, no_default) 预检全部配置后更新专用 Linux 目录。支持 mirrors.endpoint、rewrite、configs.tls 的 ca_file、cert_file、key_file 及显式 false 的 insecure_skip_verify。双向 TLS 握手由 containerd 执行。未实现密码、令牌、跳过验证或完整 YAML 规范。正则表达式由运行时编译。
- sync_yaml 成功返回 0，输入不支持返回 1，目录或写入错误返回 2，目标文件未受管理或不可安全覆盖返回 3。单文件原子替换，失败不回滚已完成的其他文件。只清理带生成标头的过期 hosts.toml，保留同目录文件和手写配置。调用方需独占可信目录。星号写入 _default。空映射表示清除受管配置。

输入上限 1 MiB，解析调用深度 48，最多 128 项镜像配置及 128 项 TLS 配置，每源最多 64 个端点和 64 条规则。单文件 1 MiB，合计 8 MiB。输出 TOML 支持可打印 ASCII，失败不替换调用方缓冲区。

### Spegel 分布式镜像路由（github.com/spegel-org/spegel）

- `spegel_parse_request(path, query_ns, allow_latest, req_out)`：解析 `/v2/<repo>/manifests/<ref>` 与 `/v2/<repo>/blobs/<digest>` 请求；校验来源注册表 `ns`（拒绝环回地址）与合法仓库名；按 K3s 默认策略拒绝 `latest` 标签（除非 `allow_latest=true`）。
- `spegel_mirror_allowed(origin, configured_nl)`：匹配已配置的镜像源列表（支持 `*` 与 `_default` 通配，始终拒绝 `localhost`/环回地址防自镜像）。
- `spegel_route_plan(req, is_mirror_header, local_has, peers_nl, peer_out)`：返回 `0(SERVE_LOCAL)`、`1(PROXY_PEER)`、`2(MISS_NO_LOOP)` 或 `3(MISS_NO_PEERS)`；携带对端镜像标记且本地缺失时必返 `MISS_NO_LOOP`，阻断 P2P 代理环路。
- `SpegelPeerTable`（64 槽）：提供 `spegel_advertise`、`spegel_withdraw` 与 `spegel_resolve`（过滤自身节点与重复条目）。

### libp2p Multiaddr 与私网 PSK 编解码（github.com/libp2p/go-libp2p）

- `multiaddr_parse`、`multiaddr_format`：编解码 `/ip4/<ipv4>/tcp/<port>/p2p/<peer_id>`、`/ip4/<ipv4>/udp/<port>/quic-v1/p2p/<peer_id>` 及 `/dns4/<host>/tcp/<port>/p2p/<peer_id>`，校验 IPv4、端口范围（1..65535）、Base58btc PeerID 与可选环回拒绝。
- `libp2p_psk_parse`、`libp2p_psk_format`：编解码 `/key/swarm/psk/1.0.0/\n/base16/\n<64-hex>` 32 字节私网预共享密钥，拒绝全零弱密钥与非十六进制输入。
