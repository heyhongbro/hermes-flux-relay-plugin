# Submitting `hermes-flux-relay` to the Hermes Plugin Catalog

The official [Hermes Plugin Catalog](https://github.com/NousResearch/hermes-agent/tree/main/plugin-catalog) admits community plugins via pull requests adding a single `plugin-catalog/<name>.yaml` manifest pinned to an exact 40-character commit SHA.

## Ready-to-Submit Catalog Entry Template

Save as `plugin-catalog/hermes-flux-relay.yaml` in a fork of `NousResearch/hermes-agent` (replacing `<40-char-commit-sha>` and `version` with the tagged release commit on `main`):

```yaml
name: hermes-flux-relay
repo: https://github.com/heyhongbro/hermes-flux-relay-plugin
sha: "<40-char-commit-sha>"
title: Hermes Flux Relay
description: "Connect a self-hosted Hermes Agent Gateway to remote Hermes Flux desktop and mobile clients (https://www.hermesflux.com, https://github.com/heyhongbro/hermes-flux) over a zero-trust Noise IK end-to-end encrypted tunnel with no inbound firewall ports, registering the flux_relay platform adapter, `hermes relay` CLI commands (`login`, `up`, `status`, `devices`, `revoke`, `unbind`), and authenticated dashboard API routes. Disclosure — spawns a persistent local Rust background daemon (hermes-flux-relay-sidecar) bound to gateway lifecycle with stdin-EOF parent guard, single-instance PID handover, and a strict minimal allowlisted environment (never inheriting full gateway process secrets); exposes authenticated FastAPI routes (`/api/plugins/hermes-flux-relay/status`, `/enroll` with `X-Hermes-Flux-Enroll` CSRF and loopback/Origin/DNS-rebinding guards); proxies strictly to loopback Hermes Gateway addresses (127.0.0.1 / ::1) verified via /api/status; makes outbound HTTPS/WSS calls to the Hermes Flux Control Plane (https://broker.hermesflux.com, migrating legacy https://cloud.hermesflux.com, overrideable via HERMES_RELAY_CONTROL_PLANE_URL) and TUF-verified Relay POP nodes; on first run downloads the version-pinned sidecar binary from https://www.hermesflux.com/releases/relay/v<version> (falling back to GitHub Releases) and verifies an embedded Ed25519 signature over SHA256SUMS.sig plus SHA-256 checksum (with GitHub SLSA build provenance workflow for tagged releases), never modifying plugin Python files; stores gateway identity keys, enrollment config, and sidecar.pid under $HERMES_HOME/relay/ (0700/0600); `hermes relay login` opens a browser and temporary loopback callback server (127.0.0.1:0/cb) with timeout while headless runs use `up --auth-key-stdin`; diagnostic telemetry is opt-in (disabled by default, respects DO_NOT_TRACK=1 and HERMES_TELEMETRY=0)."
maintainer: heyhongbro
tier: community
category: platform
requires_hermes: ">=0.21.6"
docs_url: https://github.com/heyhongbro/hermes-flux-relay-plugin#readme
version: "0.1.15"
platforms:
  - linux
  - macos
  - windows
capabilities:
  provides_tools: []
  provides_hooks: []
  provides_middleware: []
  requires_env: []
```

## Release-First Submission Checklist

1. **Merge compliance & lifecycle changes to `main`**: Ensure all L1/L2/L3 CI checks and `hermes plugins validate` pass cleanly.
2. **Cut a release tag on `main`**: Tag and push `vX.Y.Z` (or pre-release for staging tests) only when ready to publish the release assets. `.github/workflows/release-sidecar.yml` builds all 5 platform binaries, signs `SHA256SUMS.sig`, attaches GitHub SLSA build provenance attestations (`actions/attest-build-provenance@v2`), and publishes the GitHub Release.
3. **Sync the official mirror (if used)**: Ensure `https://www.hermesflux.com/releases/relay/vX.Y.Z/` carries the exact same signed `SHA256SUMS`, `SHA256SUMS.sig`, and sidecar binaries as the GitHub Release.
4. **Record the exact 40-character commit SHA**: Run `git rev-parse HEAD` on the released commit on `main` and paste it into `sha:` (update `version:` to match).
5. **Run official catalog validation locally**:
   ```bash
   # Structural catalog check (inside a NousResearch/hermes-agent checkout):
   python3 scripts/validate_plugin_catalog.py plugin-catalog/hermes-flux-relay.yaml

   # Full admission check against the pinned plugin tree:
   hermes plugins validate --install-deps --catalog-entry plugin-catalog/hermes-flux-relay.yaml /path/to/hermes-flux-relay-plugin
   ```
6. **Open the PR to `NousResearch/hermes-agent`**:
   - Only modify `plugin-catalog/hermes-flux-relay.yaml`.
   - In the PR description, document the public surfaces registered (`ctx.register_platform`, `ctx.register_cli_command("relay", ...)`, `ctx.on_unload`), the version-pinned sidecar download + Ed25519/SHA-256 verification + SLSA provenance workflow, and all Rule 13 disclosures.
   - Wait for `Plugin catalog CI` (`structural` and `pinned-source-validate`) to turn green and address maintainer review feedback.
