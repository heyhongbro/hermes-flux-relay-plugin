# Hermes Python Plugin Shell (`plugin-py/`)

本目录承载面向 `hermes-agent` 的轻量 Python 插件外壳与 CLI 入口，负责生命周期托管与用户交互，**不直接跑高并发反向代理流量**（流量由 `sidecar/` 守护进程承载）。

## 核心职责

- `plugin.yaml`：Hermes `PluginManager` 清单文件；
- `__init__.py`：注册 `gateway:startup` / `gateway:shutdown` 钩子自动拉起与优雅回收 `sidecar` 子进程；
- `cli.py`：提供用户级命令（独立 CLI 入口为 `hermes-flux-relay`）：
  - `hermes-flux-relay login`（输出控制面 `/pair` 链接，自动完成本地回环回调、PKCE 锁公钥绑定与 Ed25519 PoP 换票落盘）
  - `hermes-flux-relay up`（支持 `--auth-key-stdin` / `--auth-key-file`，无交互启动/入网）
  - `hermes-flux-relay serve`（读取 `~/.hermes-flux-relay/config.json` 拉起 Rust `sidecar`）
  - `hermes-flux-relay status`（展示平台、Sidecar 产物名与本地配置状态）
  - `hermes-flux-relay devices` / `hermes-flux-relay revoke --device-id <id>`（列出并吊销授权客户端设备）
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
# 浏览器扫码/登录授权绑定（默认控制面 https://cloud.hermesflux.com，测试期可用 --control-plane 覆盖）
hermes-flux-relay login

# 或无头服务器用一次性 Pre-Auth Key 入网（默认指向本地 Gateway 127.0.0.1:9119）
printf '%s' 'hf_pre_xxx' | hermes-flux-relay up --auth-key-stdin

# 入网后立即在后台拉起 Sidecar（或显式指定 --gateway-addr / --sidecar-bin）
printf '%s' 'hf_pre_xxx' | hermes-flux-relay up --auth-key-stdin --start --sidecar-bin /path/to/hermes-flux-relay-sidecar

# 单独启动 E2EE Sidecar 守护进程（默认 127.0.0.1:9119，可用 HERMES_GATEWAY_ADDR 或 --gateway-addr 覆盖）
hermes-flux-relay serve --gateway-addr 127.0.0.1:9119 --sidecar-bin /path/to/hermes-flux-relay-sidecar
```

### 3. 接入 Hermes Gateway 插件目录
将 `plugin.yaml` 与 `hermes_flux_relay/` 放入 Hermes Gateway 插件目录（或安装该包后由插件目录软链指向），并在网关启动钩子中加载 `hermes_flux_relay:register`，即可在 `gateway:startup` / `gateway:shutdown` 时自动托管 `sidecar`。
