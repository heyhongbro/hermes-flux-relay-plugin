# hermes-flux-relay-plugin — 当前进度看板

> 最后更新：2026-12-07

## 状态总览

- **已完成**：仓库初始化与工程安全红线 `AGENTS.md` 落地；公共协议与 `sidecar` 架构方案对齐（见 [`ARCHITECTURE.md`](./ARCHITECTURE.md) 与 [`ROADMAP.md`](./ROADMAP.md)）。
- **当前阶段**：**Phase 0（准备启动）**

## Phase 0 待办清单

- [ ] 安装开发机 Rust 工具链（`rustup` / `rustc` / `cargo`，含 `musl` 交叉目标）
- [ ] 探针核验 `hermes-agent` `PluginManager` API（hook 传参 & CLI 子命令注册方式）
- [ ] 编写 `protocol/SPEC.md` 与 `protocol/proto/*.proto`
- [ ] 生成 `protocol/test-vectors/` 并运行 Rust / TS / Python 三端自动化校验
- [ ] 打 Tag `protocol/v0.1.0`

## 本机环境核查（2026-12-07）

- `node` (`v22.22.3`)：✅ 已就绪
- `python` (`3.12.10`)：✅ 已就绪
- `rustc` / `cargo`：❌ 待安装（Phase 0 跑通 Rust 向量校验与 Phase 1 开发必需）
