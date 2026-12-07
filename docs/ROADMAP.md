# hermes-flux-relay-plugin — 开源开发路线图与验证标准

| 阶段 | 核心交付 | 验收与测试标准 |
|---|---|---|
| **Phase 0**<br>协议与黄金向量 | - 核验 `hermes-agent` `PluginManager` API（CLI 子命令扩展能力与 `gateway:startup` 传入端口参数）<br>- 编写 `protocol/SPEC.md`、4 份 `.proto`、`protocol/test-vectors/` | Rust / TypeScript / Python 三端对同一组 `test-vectors/`（含 `BE64` `2^32` 边界、`REKEY()`、`SignedEnvelope` 跨语言验签、规范化 PKCE）**100% 字节级一致通过**，打 Tag `protocol/v0.1.0` |
| **Phase 1**<br>Rust `sidecar` 核 | - 共享 `protocol` crate<br>- `Noise_IK` 响应方 + `prologue` 断言 + `REKEY()`<br>- Typed Yamux（`hyper` `HTTP_REQ` + `tokio-tungstenite` `WS_TUNNEL`，`WS_TUNNEL > HTTP_REQ`）<br>- Loopback 守卫与精确路径白名单 | 1. 本地连真实 Hermes Gateway 跑通登录、WS 对话、文件树、Range 下载与 50MB 附件；<br>2. 安全负向单测 100% 拒绝 SSRF、路径穿越、0-RTT Msg 1 载荷、篡改 `prologue`、未授权 `clientPubKey` |
| **Phase 2**<br>`plugin-py` 与分发 | - `plugin.yaml`、`__init__.py`（托管 `sidecar`）、`hermes relay` CLI + 独立 `hermes-relay` 回退命令<br>- PKCE 锁公钥 (`SHA256(... || gwPubKey)`) + Ed25519 PoP<br>- 内置 Ed25519 公钥验签 `SHA256SUMS.sig` 自举安装器 | 1. `hermes relay login` 扫码配对通过，篡改 `gwPubKey` 拒止；<br>2. `--auth-key-stdin` 在 `ps aux` / shell history 零明文泄露；<br>3. `hermes relay revoke` 写入 `revoked_devices.json` 并立即踢下线 |
| **Phase 3**<br>TUF 容灾与迁流 | - 离线 Root 验签 `PopManifest` + 委托密钥验签 `CMD_*` + 原子防回滚持久化<br>- 30s Make-Before-Break `CMD_MIGRATE_POP` 与 `<=4KB` 小分片低速适配<br>- `HTTPS_PROXY` + `rustls-native-certs` | 1. 伪造/过期/旧 `cmdEpoch` `CMD_*` 与非法跳转地址 100% 拒绝；<br>2. 迁流期间旧 POP 30s 内连接归零；<br>3. 弱网限速下 5s WS 心跳连续 10 分钟不断连 |
| **Phase 4–5**<br>CI 全平台发布与 V2 | - GitHub Actions 矩阵构建（Linux `musl` / macOS `codesign` / Win 静态）+ PyPI Platform Wheels + Ed25519 签名发布<br>- V2 预留：`peer_roomlink`、`transport_epoch` + `HKDF` 子密钥、QUIC 载波 | 全平台二进制在无 Rust 环境的干净宿主机一键安装自启动；协议向后兼容窗口 >= 2 个大版本 |
