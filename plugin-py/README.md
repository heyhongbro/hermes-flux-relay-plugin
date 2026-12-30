# Hermes Python Plugin Shell (`plugin-py/`)

本目录承载面向 `hermes-agent` 的轻量 Python 插件外壳与 CLI 入口，负责生命周期托管与用户交互，**不直接跑高并发反向代理流量**（流量由 `sidecar/` 守护进程承载）。

## 核心职责

- `plugin.yaml`：Hermes `PluginManager` 清单文件（`kind: platform`）；
- `__init__.py`：通过 `ctx.register_platform`、`ctx.register_cli_command("relay", ...)` 与 `ctx.on_unload` 注册平台适配器、`hermes relay` 子命令与卸载清理；
- `cli.py`：提供用户级命令（`hermes relay ...` 与独立 CLI `hermes-flux-relay ...` 共用）：
  - `hermes relay login` / `hermes-flux-relay login`（输出控制面 `/pair` 链接，自动完成本地回环回调、PKCE 锁公钥绑定与 Ed25519 PoP 换票落盘）
  - `hermes relay up` / `hermes-flux-relay up`（支持 `--auth-key-stdin` / `--auth-key-file`，无交互启动/入网）
  - `hermes relay serve` / `hermes-flux-relay serve`（读取 `$HERMES_HOME/relay/config.json` 或旧版 `~/.hermes-flux-relay/config.json` 拉起 Rust `sidecar`）
  - `hermes relay status` / `hermes-flux-relay status`（展示平台、Sidecar 产物名、隔离模式与本地配置状态）
  - `hermes relay doctor` / `hermes-flux-relay doctor`（只读诊断 `plugins.isolation`、网关发现、插件目录与本地状态）
  - `hermes relay devices` / `hermes relay revoke --device-id <id>`（列出并吊销授权客户端设备）
- 二进制自举校验器：首次安装按平台下载预编译静态 `sidecar`（支持镜像回退及 PyPI Platform Wheels），**通过内置 Ed25519 发布公钥强制验证 `SHA256SUMS.sig`**（可选附加 Cosign 审计证明），校验不通过立即阻断。

## 安装与使用

### 1. 安装 Python 包（本地 / Git）
```bash
pip install "git+https://github.com/heyhongbro/hermes-flux-relay-plugin.git#subdirectory=plugin-py"
# 或本地可编辑安装：
pip install -e ./plugin-py
```

### 2. 配对绑定与运行 Sidecar
在发布 GitHub Release 之前，可通过 `--sidecar-bin` 或环境变量 `HERMES_RELAY_SIDECAR_BIN` 指定编译好的 `hermes-flux-relay-sidecar` 可执行文件：

```bash
# 浏览器扫码/登录授权绑定（默认控制面 https://broker.hermesflux.com，测试期可用 --control-plane 覆盖）
hermes-flux-relay login

# 或无头服务器用一次性 Pre-Auth Key 入网（默认指向本地 Gateway 127.0.0.1:9119）
printf '%s' 'hf_pre_xxx' | hermes-flux-relay up --auth-key-stdin

# 入网后立即在后台拉起 Sidecar（或显式指定 --gateway-addr / --sidecar-bin）
printf '%s' 'hf_pre_xxx' | hermes-flux-relay up --auth-key-stdin --start --sidecar-bin /path/to/hermes-flux-relay-sidecar

# 单独启动 E2EE Sidecar 守护进程（默认 127.0.0.1:9119，可用 HERMES_GATEWAY_ADDR 或 --gateway-addr 覆盖）
hermes-flux-relay serve --gateway-addr 127.0.0.1:9119 --sidecar-bin /path/to/hermes-flux-relay-sidecar
```

### 3. 接入 Hermes Gateway 插件目录
将 `plugin.yaml`、`__init__.py` 与 `hermes_flux_relay/` 放入 `$HERMES_HOME/plugins/hermes-flux-relay`（或通过 `hermes plugins install heyhongbro/hermes-flux-relay-plugin --enable` / `hermes-flux-relay install-plugin` 自动部署），Hermes Gateway 会在加载 `flux_relay` 平台适配器时自动托管并监控 `sidecar` 子进程，并在卸载时优雅回收。

### 4. `plugins.isolation: in_process` 要求与多实例诊断
- 本插件依赖 `ctx.register_platform` 与 `ctx.register_cli_command`，需在 `$HERMES_HOME/config.yaml` 中保持 `plugins.isolation: in_process`。
- 若宿主机配置为 `plugins.isolation: host`，Hermes 会跳过嵌套 `hermes relay` 命令；请使用独立 CLI（`hermes-flux-relay doctor` / `hermes-flux-relay status`）或目录模块（`PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$HERMES_HOME/plugins/hermes-flux-relay python3 -W ignore::RuntimeWarning:runpy -m hermes_flux_relay.cli doctor` / `status`）排查修复。
- 同机存在多个受密码保护（gated）或隔离的 Hermes 实例时，自动发现将默认 fail-closed；请显式设置 `HERMES_GATEWAY_ADDR=127.0.0.1:<port>`（或 `[::1]:<port>`）或 `--gateway-addr` 指定目标。
