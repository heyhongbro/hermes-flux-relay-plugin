# AGENTS.md - hermes-flux-relay-plugin 工程纪律与安全红线

本仓库为 **完全开源** 仓库，任何提交都将对全球开发者公开审计。接手开发的 Agent 必须无条件遵守以下红线：

## 一、零信任与宿主机安全红线（不可违背）

1. **Loopback-Only 硬约束**：`sidecar/` 代理目标地址必须严格限制为 `127.0.0.1` 或 `[::1]`，启动时校验 `/api/status` 确认为真实 Hermes Gateway；严禁开放任意 Host/IP 转发或充当内网跳板；
2. **禁止持久化网关明文密码**：严禁插件在磁盘明文落盘用户的 Hermes 网关登录密码；默认在 Noise `IK` E2EE 隧道内按客户端隔离透传凭据（免密场景仅经 `0600` UDS 签发绑定 `clientPubKey` 的短效作用域 Token）；
3. **移除 `/auth/*` 泛白名单**：严格校验并限制可透传路径白名单，阻断一切 `../` 路径穿越；
4. **物理双隧道隔离**：`client_admin`（用户设备管理全权）与 `peer_roomlink`（跨网关群聊 RoomLink）必须物理分离；`peer_roomlink` 隧道严禁放行单聊、Shell、文件或管理配置 RPC；
5. **1-RTT 防重放与 `prologue` 绑定**：严禁在 Noise `IK` msg 1（0-RTT）携带任何业务 RPC；`prologue` 必须焊入 `protocol_version || instanceId || clientPubKey || gwPubKey || tunnel_kind`；
6. **下行控制指令防伪**：执行任何 `CMD_*` 下行指令前，必须校验 Control Plane Ed25519 签名、单调递增 `cmdEpoch` 防重放，且目标 `targetPopId` 必须存在于**离线根公钥验签通过的 `RegionCatalog`** 中，拒绝跳转到任意未签名地址；
7. **无回环命令行明文泄露**：Pre-Auth Key 严禁依赖裸 `--auth-key <secret>` 驻留 shell history / `ps aux`，必须支持 stdin 管道或读取后立即删除的 `0600` 临时文件。

## 二、开闭源边界铁律

1. **严禁污染开源仓**：绝对禁止在本仓库出现任何闭源云平台（`flux-cloud-platform`）的调度算法细节、内部域名拓扑、运营私钥片段、风控阈值或个人凭据；
2. **协议单一真值源**：所有公共协议变更必须先更新 `protocol/` Schema 与 `protocol/test-vectors/` 跨语言黄金测试向量，再推进 `sidecar/` 与 `plugin-py/` 实现。

## 三、测试分层与自闭环红线（L2 / L3 / L4）

- **L2 优先拦截**：能在单测（`unittest` / `cargo test`）证明的协议边界、状态机、加密向量与输入校验，一律留在 L2，不升格 E2E。
- **L3 临时真进程集成（本仓自闭环）**：Python 插件与 Rust Sidecar 必须在本仓内独立闭环验证（本地 loopback Mock Gateway + Mock Control Plane），覆盖非 9119 端口探测、规范 `instanceId` 采用、目录安装与平台适配器生命周期，不跨仓依赖闭源云平台或桌面端。
- **L4 只测公网真环境（不进外部 PR）**：真实官网安装脚本、真实公网 POP 与正式签发链路仅归 L4 巡检/发版验证，不作 L3 重复回归。
- **E2E 卫生纪律**：L3 测试零 `sleep` 盲等、零外网依赖、零硬编码固定端口。

## 四、经验沉淀与外部贡献规则

- **工程教训日志**：见 [LESSONS.md](LESSONS.md)（出现热修或跨语言联调踩坑后及时记录，重复教训晋升为自动化测试或本文件红线）；
- **外部贡献策略**：见 [CONTRIBUTING.md](CONTRIBUTING.md)（仅接受 Issue，不直接接受外部 PR）。

## 五、插件（`protocol` / `sidecar` / `plugin-py`）核心算法与生命周期守则（改代码必守）

1. **Noise `IK` 密码套件与自动 Rekey**：强制 `Noise_IK_25519_AESGCM_SHA256` 且 Msg1（`96 B`）/Msg2（`48 B`）载荷必须为 `0` 字节，单帧明文上限 `65_519 B`（密文 `65_535 B`）并保留 `u64::MAX` nonce；`prologue` 严格编码 `hermes-flux-noise-ik-v1\0` + `u16_be` 长度前缀的非空 `version`、`instance_id`、`client_pub_key`、`gw_pub_key`、`tunnel_kind`（Ed25519 身份键与 X25519 Noise 静态键使用独立 32B 种子）；单向达 `2^20` 帧或 `1 GiB` 自动 `rekey`（不重置单调 nonce），会话按 `22h–24h`（`MAX_SESSION_SECS = 86_400` 含随机抖动）触发 Make-Before-Break 重连轮换。
2. **外层建连、自适应心跳与防惊群迁移**：首帧 `AuthHello`（`<= 4 KiB`、`3s` 超时）遇 `!AuthAck.ok` 立即中止；当 `PopManifest` 端点带非空 `spki_pin_sha256` 时须在 WebPKI 之余强校验叶证书 SPKI SHA-256 指纹。心跳采用自适应双模，待机无活跃流默认 `10_000ms` 心跳（`±10%` 抖动）与 `30_000ms` 独立 `blackhole_timeout` 定时器，存在活跃会话自动切入 `3000ms / 12000ms`（维护 10 样本中位数 RTT，WS `4009` 须停止重连且不清除本地凭据）。启动及每 `300s` 对所有可信候选 POP 并发执行 TLS 验证+WS101 单次 1-RTT 探测（最多 3 次、单次 `<= 1500ms`、总预算 `>= 300ms`、去首取中位数；非回环 `< 3ms` 记告警），未固定 `preferred_pop_id` 时须同时满足迟滞（`cand + 50 <= curr` 且 `cand <= curr * 0.65`）、连续 3 次命中、无活跃流与 `600s` 冷却后以 `10s` 超时 Make-Before-Break 切换；收到 `CmdMigratePop` 或 `CmdForceReconnect` 须在上限窗口内随机抖动 `jitter_max_ms` 后再迁移或重连，断连故障转移首轮排除失败 POP 并按带抖动的 `1s/2s/5s/15s` 退避。
3. **TUF 清单防回滚、控制指令与授权校验**：`PopManifest` 须根公钥验签、未过期且防回滚，编译期 `HERMES_RELAY_PINNED_ROOT_VK_HEX` 与 `anti_rollback.json`（`0700` 目录 + `0600` 原子写入）锁死根公钥；`CMD_*` 经委托密钥验签、核对 `instance_id`/`gw_pub_key`、保持 `cmd_epoch` 严格递增且 `MigratePop` 目标必须在 `known_pops` 白名单内。`ConnectReq` 仅放行 `tunnel_kind == "client_admin"`、匹配 `instance_id` 且未吊销的 32B `client_pub_key`（缓存未命中时拉取 `/v1/instances/{id}/devices` 刷新），`read_msg1` 后复核 `remote_static` 一致；`CmdDisconnectRevoked` 原子持久化吊销、清 `CookieJar` 并立即断会话。
4. **Yamux 调度、流控与回环 HTTP/WS 守卫**：强制三层 `biased` 调度（`ctrl > WS_TUNNEL > HTTP_REQ`），Yamux 与 `SubstreamFrame` 上限 `1 MiB`（每片预留 `12 B` 头），上行每 `16_384 B`（限速 `4_096 B`）补发 `SessionCredit`，下行受 `65_536 B` 窗口约束（阻塞 `60s` 断会话）且 `low_rx` 按 `QuotaState` 限速最高 `1500ms`/帧；HTTP 仅放行指定方法与 `/api/*`（禁 `/api/ws`）及登录/状态/ticket 端点，WS 仅放行 `/api/ws`，URL 解码前后严阻 `../` 与编码特殊字符，剥离 `Cookie/Host/Origin/X-Forwarded-*`、拦截 `3xx` 重定向（`502`），Cookie 仅内存按 `remote_static` 隔离。
5. **Python 安装校验与生命周期**：入口先从 `sys.modules` 驱逐旧版 `hermes_flux_relay` 子模块防热加载残留，`check_requirements()` 保持被动无副作用且懒继承 `BasePlatformAdapter`；Sidecar 优先 `hermesflux.com` 镜像回退 GitHub Releases，先用内置 Ed25519 公钥验签 `SHA256SUMS.sig` 再核验 `.tmp` 文件 SHA-256 并原子替换（`0755`）；PKCE/PoP 绑定 `gw_pub_key` 经 `127.0.0.1:0 /cb` 回调并首次锁死 `rootPubKeyHex`，CLI 脱敏 `hf_pre_*`/`Bearer`，`up` 保留已有 Git/目录安装，`state_dir` 统一对账防分裂，网关发现仅认 `/api/status` 验明的本机回环进程，绝不经 `argv` 传密文且启动 sidecar 一律经 `build_sidecar_process_env(...)` 从空字典构造最小白名单环境（严禁 `os.environ.copy()` 透传宿主密钥或隐式透传 `HERMES_RELAY_INSECURE_WS_TEST`；Windows 仅保留 `SYSTEMROOT`/`SYSTEMDRIVE`/`WINDIR`），支持热加载 `1.5s` 兜底与上限 `30s` 退避自愈。
