# Rust E2EE Tunnel Sidecar (`sidecar/`)

本目录承载跨平台静态编译的高性能 **Rust (`tokio`)** 隧道守护进程，随 `plugin-py/` 托管或通过独立 CLI（`hermes-flux-relay up`）运行，对 Hermes Gateway 内核零侵入。

## 模块划分

- `identity/`：宿主机独立 **Ed25519** 身份密钥与 **X25519** Noise 静态密钥生成及 `0600` 存储、授权 `clientPubKey` 白名单、`revoked_devices.json` 离线吊销列表；
- `crypto/`：`Noise_IK_25519_AESGCM_SHA256` 1-RTT 握手（`65,519 B` 明文上限、正常 `16 KB` / 低速 `<= 4 KB` 分片、确定性 `REKEY()`）、长度前缀 `prologue` 强绑定与 `noise.remote_static()` 断言、逻辑 `TunnelSession` 会话密钥管理（预留 `transport_epoch + seq` 支持 V2 无断流切换）；
- `scheduler/`：Bootstrap 双引导域、TUF 双层验签 `PopManifest` 与 `SignedEnvelope`（先验签后解码 + 原子防回滚持久化）、并发 Region Probe 测速、响应 `CMD_MIGRATE_POP`（30s Make-Before-Break）、`CMD_FORCE_RECONNECT`、`CMD_UPDATE_STANDBY`、`CMD_DISCONNECT_REVOKED`；
- `mux/`：Yamux 多路复用帧层（严格优先级 `WS_TUNNEL > HTTP_REQ`，外层 `SESSION_CREDIT` 独立流控，与底层 WSS/QUIC 载波解耦；支持 `HTTPS_PROXY` 与 `rustls-native-certs`）；
- `proxy/`：物理拆分 `client_admin`（V1 启用）与 `peer_roomlink`（V2 预留）双隧道处理器；Typed `HTTP_REQ`（`hyper`）与 `WS_TUNNEL`（`tokio-tungstenite`）回环翻译、强锁 `127.0.0.1`/`[::1]` 与 `/api/status` 验真、规范化路径白名单、重写 `Host`/`Origin` 与按 `noise.remote_static()` 隔离的隧道内内存 CookieJar。
