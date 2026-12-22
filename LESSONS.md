# LESSONS.md — Relay Plugin Engineering Lessons Log

> 活的工程教训日志：记录合并后热修、跨语言协议向量踩坑与 AI 自动化开发防线。
> 接手开发的 Agent 在修改 `protocol/`、`sidecar/`、`plugin-py/` 前应先查阅本文件；高频重复教训应晋升至 `AGENTS.md` 或自动化测试。

## 记录模板

```markdown
### YYYY-MM-DD — <简短标题>
- **影响范围**：`sidecar/` 或 `plugin-py/` 或 `protocol/`
- **现象**：出了什么问题 / 为什么需要热修
- **根因**：为什么现有门禁或单测没有提前拦住
- **预防规则**：后续开发/审查必须遵守的具体规则
- **门禁状态**：`logged` | `promoted to AGENTS.md` | `automated in tests`
```

### 2026-12-22 — Sidecar 子进程最小环境变量隔离（PR #172395 审核要求）
- **影响范围**：`plugin-py/`、`scripts/verify_hermes_host.py`
- **现象**：`__init__.py`、`cli.py up --start` 与 `cli.py serve` 三处启动 `hermes-flux-relay-sidecar` 时直接调用 `os.environ.copy()`，将宿主机完整环境变量（含 LLM API Key、Bot Token 等）透传给下载的原生伴生进程；在 `NousResearch/hermes-agent#172395` 审核中被要求收敛为仅传必需配置。
- **根因**：早期实现以 `os.environ.copy()` 作为基础环境 dict，仅覆盖 `HERMES_RELAY_*` 变量，缺少集中式白名单环境构造器与防泄露单测 / `/proc/<pid>/environ` 校验。
- **预防规则**：所有 sidecar 启动路径必须统一调用 `build_sidecar_process_env(...)` 从空字典构造最小环境变量（禁止 `os.environ.copy()`）；仅允许显式传参的 `insecure_ws_test=True` 写入 `HERMES_RELAY_INSECURE_WS_TEST=1`，禁止透传宿主环境中的 `HERMES_RELAY_INSECURE_WS_TEST`、`HERMES_RELAY_ROOT_KEYRING_HEX` 等调试/覆写变量；Windows 下仅大小写不敏感保留 `SYSTEMROOT`/`SYSTEMDRIVE`/`WINDIR` 以保障 Winsock 正常工作。
- **门禁状态**：`automated in tests + promoted to AGENTS.md`
