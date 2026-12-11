# Contributing to Hermes Flux Relay Plugin

Thank you for your interest in **Hermes Flux Relay Plugin**!

## Policy: Issues Only (No External Pull Requests)

**We do not accept direct Pull Requests from external contributors.** Only project collaborators can open and merge PRs.

### Why?

1. **Zero-trust & host security boundaries**: This plugin bridges local Hermes Gateways via Noise `IK` E2EE tunnels, loopback-only sidecar proxies, and Ed25519-signed control commands (`AGENTS.md`).
2. **Cross-language protocol parity**: Protocol changes must stay synchronized across `protocol/` schemas, golden vectors, Rust `sidecar/`, Python `plugin-py/`, and `hermes-flux` / `flux-cloud-platform`.
3. **AI-assisted internal pipeline**: All community feedback is triaged via **Issues** and landed through our internal verification pipeline (L1 golden vectors, L2 unit/security tests, L3 lifecycle tests).

## How to Contribute

Please open a **GitHub Issue** for bug reports, feature requests, or security reports.

If you have already prototyped a fix on your own fork, include a link to your fork branch or compare URL in the Issue. If adopted, we will re-verify and land it through our internal pipeline with `Co-authored-by:` attribution.

---

# 贡献指南（仅接受 Issue，不接受外部 PR）

感谢关注 **Hermes Flux Relay Plugin**！

本仓库**不直接接受外部 Pull Request**（仅限项目 Collaborator 创建与合并 PR），所有问题反馈与建议统一通过 **GitHub Issue** 提交；如果你已在个人 Fork 中写好修复，可在 Issue 中附上 Fork 分支对比链接，采纳后将通过内部全套安全与协议门禁合入并保留 `Co-authored-by:` 署名。
