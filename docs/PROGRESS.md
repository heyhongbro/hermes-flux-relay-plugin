# hermes-flux-relay-plugin — 当前进度看板

> 最后更新：2026-12-07

## 状态总览

- **已完成**：仓库初始化与工程安全红线 `AGENTS.md` 落地；公共协议与 `sidecar` 架构方案对齐；**Phase 0（L1 协议规范、4 份 `.proto`、Rust `hermes-relay-protocol` crate 及 Python/TS/Rust 三端黄金向量字节级一致通过）已完成**；**Phase 1（Batch 1A/1B Rust `sidecar` + 4/4 L2 安全负向测试 + TS 跨语言 L3 联调）全部通过**；**Phase 2（`plugin-py` 平台自动选包、Ed25519 `SHA256SUMS.sig` 验签、PKCE/PoP、`hermes-relay` CLI 与 5/5 单测）已完成**；**Phase 3（`sidecar` TUF 多 POP 校验、Make-Before-Break `CMD_MIGRATE_POP` 迁流、心跳黑洞检测与自动切备，通过 L4 多 POP 混沌演练）已完成**。
- **当前阶段**：**L1–L4 全部验收通过，就绪进入 Phase 4（L5 公网双节点与真机 24 小时稳定性灰度）**

## Phase 0 完成清单

- [x] 安装开发机 Rust 工具链（`rustc 1.100.1` / `cargo 1.100.1`，`stable-x86_64-pc-windows-gnu`）
- [ ] 探针核验 `hermes-agent` `PluginManager` API（hook 传参 & CLI 子命令注册方式，延至 Phase 2 `plugin-py` 前实测）
- [x] 编写 `protocol/SPEC.md` 与 `protocol/proto/*.proto`
- [x] 生成 `protocol/test-vectors/vectors-v0.1.0.json` 并运行 Rust / TS / Python 三端自动化校验（100% 通过）
- [x] 封装 `protocol/rust/` (`hermes-relay-protocol`) 并打 Tag `protocol/v0.1.0`

## 本机环境核查（2026-12-07）

- `node` (`v22.22.3`)：✅ 已就绪
- `python` (`3.12.10`)：✅ 已就绪
- `rustc` / `cargo` (`1.100.1` GNU)：✅ 已就绪
