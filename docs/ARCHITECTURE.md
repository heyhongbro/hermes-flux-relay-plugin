# hermes-flux-relay-plugin — 开源协议与宿主机 Sidecar 架构规范

> 本仓库为**完全开源、可公开审计**的零信任接入组件与跨端公共协议真值源。所有协议字段、加密细节与安全边界均对外部开发者透明审计。

---

## 1. 组件分层与技术栈

| 模块 | 实现语言 | 职责 |
|---|---|---|
| `protocol/` | Proto3 + 跨语言黄金测试向量 | 公共帧格式、`Noise_IK_25519_AESGCM_SHA256` 规范、TUF 双层 `SignedEnvelope`、PKCE PoP 契约 |
| `sidecar/` | **Rust (`tokio`)** | 跨平台静态守护进程（Linux `musl` + `rustls`、macOS `codesign`、Windows 静态），负责 WSS 传输、Noise_IK 响应方、Yamux 多路复用、Loopback-Only 安全代理 |
| `plugin-py/` | **Python 3.10+** | 极薄 Hermes Gateway 插件壳（`gateway:startup`/`shutdown`、`hermes relay` CLI + 独立 `hermes-relay` 回退命令、内置 Ed25519 公钥验签自举安装 `sidecar`） |

---

## 2. 分层传输与加密规范（V1）

### 2.1 分层模型
```text
WSS (TLS 1.3 over TCP/443, 抽象载波接口预留 V2 QUIC)
 └── Outer TunnelFrame (Proto3 明文外层信封)
      ├── AUTH_HELLO { bytes pop_ticket }         # 建连后 3s 内首帧二进制鉴权（pop_ticket 为不透明字节）
      ├── AUTH_ACK / PING / PONG                  # 免限速控制通道
      ├── SESSION_CREDIT { client_id, delta }     # 外层按客户端独立字节信用流控（正常 64KB / 低速 16KB）
      ├── QUOTA_STATE { ... }                     # 下行限速提示（客户端做安全范围钳制）
      ├── SignedEnvelope cmd_envelope             # 签名下行控制指令（CMD_MIGRATE_POP 等）
      ├── CONNECT_REQ { instance_id, client_pub_key, tunnel_kind }
      └── NOISE_DATA { bytes ciphertext }         # <= 65,535B（含 16B AEAD tag；明文 <= 65,519B）
           └── Noise_IK_25519_AESGCM_SHA256 密文流
                └── Yamux 多路复用（严格优先级 WS_TUNNEL > HTTP_REQ）
                     ├── WS_TUNNEL: WsOpen -> WsOpenAck + WsFrame* / WsClose (Rust tokio-tungstenite)
                     └── HTTP_REQ:  HttpReqHead + BodyChunk* -> HttpResHead + Data* / End (Rust hyper)
```

### 2.2 密码学与防重放铁律
1. **唯一加密套件**：全端统一 **`Noise_IK_25519_AESGCM_SHA256`**，严禁任何降级或算法协商。
2. **1-RTT 禁令**：Noise Msg 1 严禁携带任何业务 RPC；所有业务载荷必须在握手完成后的传输态收发。
3. **分片上限与动态小分片**：Noise 单帧最大 `65,535 B`（含 16 B tag），明文上限 **`65,519 B`**。正常默认 `16,384 B`；当收到低带宽限速提示时自动缩至 **`<= 4,096 B`**、批量 `HTTP_REQ` 窗口缩至 `8–16 KB`，结合 `WS_TUNNEL > HTTP_REQ` 调度保护 5s 心跳。
4. **Nonce 与确定性 Rekey**：12 字节 Nonce 为 `0x00000000 || BE64(n)`；每方向每 `2^20` 帧或 `1 GiB` 明文触发确定性 `CipherState::Rekey()`；单次会话最长 `24h` 后发起干净的 1-RTT 重握手；V2 预留 `HKDF-SHA256(ikm=session_key, salt=BE64(transport_epoch), info="hermes-flux-v2-subkey")`。
5. **密钥分离**：宿主机身份签名密钥（**Ed25519**）与 Noise 静态密钥（**X25519**）严格分离生成。
6. **长度前缀规范化 `prologue`**：
   `b"hermes-flux-noise-ik-v1\0" || u16_be(len(ver)) || ver || u16_be(len(instanceId)) || instanceId || u16_be(32) || clientPubKey || u16_be(32) || gwPubKey || u16_be(len(tunnel_kind)) || tunnel_kind`
   - V1 仅启用 `tunnel_kind = "client_admin"`（`peer_roomlink` 保留在协议中供 V2 启用）。
   - 握手完成后，`sidecar` **强制断言 `noise.remote_static() == CONNECT_REQ.clientPubKey == prologue.clientPubKey`**，且验证其存在于本地 `0600` 授权 `clientPubKey` 白名单中。

---

## 3. TUF 双层 PKI 与下行指令防伪

1. **双层签名信任模型**：
   - **离线 Root Ed25519 公钥**（内置于 `sidecar`）：仅用于验签低频更新的静态节点清单 `PopManifest`（含 `popId`、`wssHost`、`spkiPin`、单调 `manifestVersion`、`expiresAt`）以及委托在线 `cmd_signing_key`（带 `keyId` 与有效期）。
   - **在线委托密钥**：签发实时 `CMD_*` 控制指令。
2. **验签先于解码**：所有签名对象封装在 `SignedEnvelope { key_id, payload_bytes, signature }` 中，必须先对 `domain_sep || payload_bytes` 完成 Ed25519 验签，再反序列化 Protobuf。
3. **防回滚与防重放**：`sidecar` 通过 `temp + fsync + rename`（`0600`）原子持久化 `manifestVersion` 与 `lastAppliedCmdEpoch`；拒绝任何未在 `PopManifest` 中的跳转目标或旧 `cmdEpoch` 重放。

---

## 4. 宿主机 Loopback 守卫与跨平台安装

1. **Loopback-Only 物理边界**：`sidecar` 仅连 `127.0.0.1` 或 `[::1]`，启动时探活 `GET /api/status` 确认为真实 Hermes Gateway；支持 `HTTPS_PROXY` (`HTTP CONNECT`) 与 `rustls-native-certs`。
2. **Typed 子流消除走私**：用 `hyper`（`HTTP_REQ`）与 `tokio-tungstenite`（`WS_TUNNEL`）替代原始字节透传，规范化拦截 `..`/`%2e`/`%2f`/`%5c`，仅放行 `POST /auth/password-login`、`GET /api/status`、`POST /api/auth/ws-ticket`、`GET /api/ws`、`/api/*`；剥离客户端 `Cookie`/`X-Forwarded-*`，重写 `Host`/`Origin` 为本机回环地址。
3. **身份隔离与单活踢旧**：内存 `CookieJar` 严格按已验真的 `noise.remote_static()` 隔离（绝不落盘明文密码）；收到签名 `CMD_DISCONNECT_REVOKED` 时同步写入 `revoked_devices.json` 并立即销毁对应会话与 CookieJar；同设备并发冲突使用 WS 关闭码 `4009 SESSION_DISPLACED`。
4. **安全自举安装**：`plugin-py` 通过内置 Ed25519 发布公钥验证 `SHA256SUMS.sig`（零外部 `cosign` CLI 依赖，支持镜像回退与 PyPI Platform Wheels）；Pre-Auth Key 仅允许 `--auth-key-stdin` 或读取后立即销毁的受限权限临时文件。
