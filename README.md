# Hermes Flux Relay (`hermes-flux-relay`)

Open-source zero-trust end-to-end encrypted (E2EE) relay plugin, public protocol contract, and Rust sidecar manager for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

- **Official Website**: [https://www.hermesflux.com](https://www.hermesflux.com)
- **Hermes Flux Client (Desktop & Mobile Workbench)**: [https://github.com/heyhongbro/hermes-flux](https://github.com/heyhongbro/hermes-flux)
- **Relay Plugin & Public Protocol**: [https://github.com/heyhongbro/hermes-flux-relay-plugin](https://github.com/heyhongbro/hermes-flux-relay-plugin)

## What It Does

`hermes-flux-relay` bridges your self-hosted [Hermes Agent](https://github.com/NousResearch/hermes-agent) Gateway with remote [Hermes Flux](https://github.com/heyhongbro/hermes-flux) desktop and mobile clients (Windows, macOS, Linux, iOS, and Android) over an outbound zero-trust encrypted tunnel — with **no inbound firewall ports, public IP exposure, or reverse-proxy setup required**.

Specifically, this plugin provides:

- **Gateway Platform Adapter (`flux_relay`)**: Registers via `ctx.register_platform` to manage the local Rust tunnel daemon (`hermes-flux-relay-sidecar`), automatically discovering your local Hermes Gateway loopback port via `/api/status`, enforcing single-instance PID handover across restarts, auto-recovering on unexpected sidecar exits, and shutting down cleanly when the gateway stops or unloads.
- **Native `hermes relay` CLI Commands**: Registers `hermes relay <login|up|status|devices|revoke|unbind>` for browser PKCE pairing (`login`), headless pre-auth key enrollment (`up --auth-key-stdin`), live status & sidecar diagnostics (`status`), multi-device authorization & revocation (`devices` / `revoke`), and local enrollment cleanup (`unbind`).
- **Auditable E2EE Tunneling & Loopback Isolation**: Terminates `Noise_IK_25519_AESGCM_SHA256` inside the local Rust sidecar and forwards only allowlisted HTTP/WebSocket traffic to local loopback (`127.0.0.1` / `[::1]`), ensuring relay POP nodes forward ciphertext only.
- **Seamless Companion for Hermes Flux Clients**: Lets [Hermes Flux](https://github.com/heyhongbro/hermes-flux) clients reach your gateway whether on LAN, Tailscale, or roaming across mobile networks.

## Repository Layout

```text
hermes-flux-relay-plugin/
├── AGENTS.md           # Host zero-trust safety rules and engineering workflow
├── plugin.yaml         # Native Hermes Agent plugin manifest (kind: platform)
├── __init__.py         # Hermes plugin register(ctx) bridge
├── protocol/           # Shared protocol contract (Protobuf/JSON Schema, Noise IK, CMD_* frames, golden vectors)
├── plugin-py/          # Python plugin shell & standalone CLI (hermes-flux-relay)
├── sidecar/            # Open-source Rust async tunnel daemon (Noise IK, Yamux, Loopback-Only guard)
└── docs/               # Architecture, roadmap, and catalog submission guide
```

## Installation

### Option 1: Install from the Hermes Plugin Catalog (Recommended)

```bash
hermes plugins install hermes-flux-relay --enable
```

### Option 2: Install Directly from GitHub

```bash
hermes plugins install heyhongbro/hermes-flux-relay-plugin --enable
# Validate manifest, capabilities, and dependencies locally:
hermes plugins validate ~/.hermes/plugins/hermes-flux-relay --install-deps
```

Once installed and enabled, manage pairing and relay status with `hermes relay <login|up|status|devices|revoke|unbind>`.

### Option 3: Standalone CLI (`uv` / `pipx`)

```bash
pipx install https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v0.1.15/hermes_flux_relay-0.1.15-py3-none-any.whl
# or with uv:
uv tool install https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v0.1.15/hermes_flux_relay-0.1.15-py3-none-any.whl
```

## Quick Start

```bash
# Interactive PKCE pairing (opens browser and waits on loopback callback)
hermes relay login

# Headless enrollment via single-use pre-auth key on stdin
printf '%s' 'hf_pre_xxx' | hermes relay up --auth-key-stdin

# Inspect plugin status, enrolled instance ID, and active sidecar PID
hermes relay status

# List and revoke authorized client devices
hermes relay devices
hermes relay revoke --device-id <device-id>
```

## Core Security & Transport Features

1. **Auditable Zero-Trust E2EE**: Gateway identity keys never leave the host; client traffic rides inside `Noise_IK_25519_AESGCM_SHA256` (1-RTT replay protection and canonical `prologue` binding) so relay POP nodes forward ciphertext only.
2. **Loopback-Only Proxy Boundary**: The Rust sidecar proxies strictly to local loopback addresses (`127.0.0.1` / `[::1]`) verified via `/api/status`, enforces strict path allowlists, strips sensitive headers, and isolates `client_admin` and `peer_roomlink` (reserved) tunnels.
3. **Phishing-Resistant PKCE + PoP Pairing**: `hermes relay login` binds PKCE challenges with `SHA256(... || gwPubKey)` and signs Ed25519 Proof-of-Possession over the gateway identity key.
4. **Dual-Layer TUF Verification & Smooth Failover**: POP manifests and `CMD_*` control frames are verified against a pinned root key and delegated signing keys, with jittered Make-Before-Break migration.

## Disclosure

In accordance with the Hermes Plugin Catalog transparency guidelines:

- **Background Sidecar Process & Lifecycle Guard**: Enabling the `flux_relay` platform adapter spawns a persistent local Rust daemon (`hermes-flux-relay-sidecar`) as a child process of the Hermes Gateway with a **strict minimal allowlisted environment** (`build_sidecar_process_env`, never inheriting full gateway process secrets such as LLM API keys or bot tokens; on Windows only `SYSTEMROOT`/`SYSTEMDRIVE`/`WINDIR` are retained for Winsock). On startup, the plugin enforces single-instance handover per state directory via `sidecar.pid` (only signaling verified `hermes-flux-relay-sidecar` processes) and watches parent stdin EOF so orphaned sidecars exit immediately if the gateway terminates unexpectedly.
- **Authenticated Dashboard API Bridge**: Exposes `dashboard/api.py` (`GET /api/plugins/hermes-flux-relay/status` and `POST /api/plugins/hermes-flux-relay/enroll`) protected by Hermes Gateway authentication, the `X-Hermes-Flux-Enroll: 1` CSRF header, and loopback/Origin/Host DNS-rebinding guards. It never accepts a client-supplied `control_plane_url`.
- **Loopback-Only Local Gateway Access**: The plugin probes local loopback addresses (`127.0.0.1` / `[::1]`) using `/api/status` (and optionally inspects Hermes' local `spawn-ledger.json` and `gateway_state.json`) to locate the running Hermes Gateway. It never binds public interfaces or forwards non-loopback hosts.
- **Outbound Network Connections**: Once enrolled, the sidecar and CLI communicate over HTTPS/WSS with the Hermes Flux Control Plane (`https://broker.hermesflux.com`, automatically migrating legacy `https://cloud.hermesflux.com` configs, overrideable via `HERMES_RELAY_CONTROL_PLANE_URL`) and TUF-verified Relay POP endpoints to maintain the encrypted tunnel and fetch POP assignments.
- **Version-Pinned Sidecar Binary Download**: If no local `HERMES_RELAY_SIDECAR_BIN` is provided, first run fetches the platform binary (`hermes-flux-relay-sidecar-<triple>`) from the version-pinned release mirror (`https://www.hermesflux.com/releases/relay/v<version>`, falling back to `https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v<version>`). The downloaded binary must pass embedded Ed25519 signature verification over `SHA256SUMS.sig` and SHA-256 verification before execution (`.github/workflows/release-sidecar.yml` also generates GitHub SLSA build provenance attestations for tagged releases). It never modifies or replaces the plugin's own Python source files.
- **Local State & Credentials**: Enrollment state, generated Ed25519/X25519 gateway keys, anti-rollback counters, and `sidecar.pid` are stored with `0700`/`0600` permissions under `$HERMES_HOME/relay/` (or `~/.hermes-flux-relay/`). The plugin never reads credential stores belonging to other tools and never persists plaintext gateway passwords on disk.
- **Interactive Browser Pairing**: Running `hermes relay login` starts a temporary loopback HTTP callback server (`127.0.0.1:0/cb`) with a finite timeout (default 300s) and launches the system browser unless `--no-browser` or `--no-wait` is passed. Unattended and cron workflows should use `hermes relay up --auth-key-stdin`.
- **Opt-In Telemetry**: Diagnostic telemetry is disabled by default (`opt_in: false` in `telemetry.json`) and strictly honors `DO_NOT_TRACK=1` and `HERMES_TELEMETRY=0`.

## Local Container Verification

```bash
cargo build --manifest-path sidecar/Cargo.toml --bin hermes-flux-relay-sidecar
docker run --rm --entrypoint bash \
  -v "$PWD:/plugin:ro" \
  -v "$PWD/sidecar/target/debug:/sidecar:ro" \
  -e HERMES_HOME=/tmp/hermes-home \
  nousresearch/hermes-agent:latest \
  -lc "python3 /plugin/scripts/verify_hermes_host.py --plugin-dir /plugin --sidecar-bin /sidecar/hermes-flux-relay-sidecar --require-hermes-host"
```

## Documentation

- Architecture: [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)
- Roadmap & Progress: [`docs/ROADMAP.md`](./docs/ROADMAP.md) · [`docs/PROGRESS.md`](./docs/PROGRESS.md)
- Protocol Contract & Golden Vectors: [`protocol/README.md`](./protocol/README.md)
- Catalog Submission Guide: [`docs/CATALOG_SUBMISSION.md`](./docs/CATALOG_SUBMISSION.md)
- Security & Engineering Rules: [`AGENTS.md`](./AGENTS.md)
