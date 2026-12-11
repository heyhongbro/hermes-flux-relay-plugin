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
