"""Platform auto-selection, mirror fallback, and Ed25519 SHA256SUMS.sig verification."""

from __future__ import annotations

import hashlib
import os
import platform
import urllib.request
from pathlib import Path
from typing import Callable, Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .state import PLUGIN_VERSION

# Default release Ed25519 verifying key (32-byte raw hex; overrideable via env/arg in tests)
DEFAULT_RELEASE_ED25519_PUB_HEX = (
    "6b3ace875d45b6c83bb9eaf47fc0b7f2e870be3894c3ef72c15a83ec589c8d66"
)

DEFAULT_MIRRORS = (
    f"https://www.hermesflux.com/releases/relay/v{PLUGIN_VERSION}",
    "https://www.hermesflux.com/releases/relay/latest",
    f"https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v{PLUGIN_VERSION}",
    "https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/latest/download",
)


def resolve_mirrors(
    explicit_mirrors: Optional[Iterable[str]] = None,
) -> tuple[str, ...]:
    if explicit_mirrors is not None:
        custom = [m.strip().rstrip("/") for m in explicit_mirrors if m and m.strip()]
        return tuple(custom) if custom else DEFAULT_MIRRORS
    env_raw = os.environ.get("HERMES_RELAY_MIRRORS", "").strip()
    if not env_raw:
        return DEFAULT_MIRRORS
    custom = [m.strip().rstrip("/") for m in env_raw.split(",") if m.strip()]
    out = list(dict.fromkeys([*custom, *DEFAULT_MIRRORS]))
    return tuple(out)


def detect_platform_triple(
    sys_name: Optional[str] = None,
    machine_name: Optional[str] = None,
) -> str:
    os_raw = (sys_name or platform.system()).strip().lower()
    arch_raw = (machine_name or platform.machine()).strip().lower()

    if os_raw.startswith("win"):
        os_tag = "pc-windows-msvc"
    elif os_raw == "darwin":
        os_tag = "apple-darwin"
    elif os_raw == "linux":
        os_tag = "unknown-linux-musl"
    else:
        raise ValueError(f"Unsupported OS for sidecar binary: {os_raw}")

    if arch_raw in ("x86_64", "amd64", "x64"):
        arch_tag = "x86_64"
    elif arch_raw in ("arm64", "aarch64"):
        arch_tag = "aarch64"
    else:
        raise ValueError(f"Unsupported architecture for sidecar binary: {arch_raw}")

    return f"{arch_tag}-{os_tag}"


def sidecar_asset_name(triple: Optional[str] = None) -> str:
    t = triple or detect_platform_triple()
    ext = ".exe" if "windows" in t else ""
    return f"hermes-flux-relay-sidecar-{t}{ext}"


def verify_sha256sums_signature(
    sums_bytes: bytes,
    sig_bytes: bytes,
    ed25519_pub_bytes: Optional[bytes] = None,
) -> None:
    pub_raw = ed25519_pub_bytes or bytes.fromhex(DEFAULT_RELEASE_ED25519_PUB_HEX)
    if len(pub_raw) != 32:
        raise ValueError("Ed25519 release public key must be 32 bytes")
    if len(sig_bytes) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")
    vk = Ed25519PublicKey.from_public_bytes(pub_raw)
    try:
        vk.verify(sig_bytes, sums_bytes)
    except InvalidSignature as exc:
        raise ValueError("SHA256SUMS.sig verification failed") from exc


def parse_expected_sha256(sums_text: str, asset_name: str) -> str:
    for line in sums_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("*") == asset_name:
            return parts[0].lower()
    raise ValueError(f"Asset {asset_name} not found in SHA256SUMS")


def verify_binary_checksum(binary_path: Path, sums_text: str, asset_name: str) -> str:
    expected = parse_expected_sha256(sums_text, asset_name)
    digest = hashlib.sha256(binary_path.read_bytes()).hexdigest().lower()
    if digest != expected:
        raise ValueError(
            f"SHA-256 checksum mismatch for {asset_name}: expected {expected}, got {digest}"
        )
    return digest


def _default_fetch(url: str) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
        return resp.read()


def download_sidecar_with_fallback(
    dest_dir: Path,
    asset_name: Optional[str] = None,
    mirrors: Optional[Iterable[str]] = None,
    ed25519_pub_bytes: Optional[bytes] = None,
    fetcher: Callable[[str], bytes] = _default_fetch,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = asset_name or sidecar_asset_name()
    resolved_mirrors = resolve_mirrors(mirrors)
    last_err: Optional[Exception] = None

    for base in resolved_mirrors:
        base_clean = base.rstrip("/")
        try:
            sums_bytes = fetcher(f"{base_clean}/SHA256SUMS")
            sig_bytes = fetcher(f"{base_clean}/SHA256SUMS.sig")
            verify_sha256sums_signature(sums_bytes, sig_bytes, ed25519_pub_bytes)
            bin_bytes = fetcher(f"{base_clean}/{name}")
            tmp_path = dest_dir / f"{name}.tmp"
            final_path = dest_dir / name
            tmp_path.write_bytes(bin_bytes)
            verify_binary_checksum(tmp_path, sums_bytes.decode("utf-8"), name)
            tmp_path.replace(final_path)
            if os.name != "nt":
                os.chmod(final_path, 0o755)
            return final_path
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            tmp_path = dest_dir / f"{name}.tmp"
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            continue

    raise RuntimeError(f"Failed to download verified sidecar from all mirrors: {last_err}")


def resolve_sidecar_binary(
    explicit_path: Optional[str] = None,
    cache_dir: Optional[Path] = None,
) -> Path:
    override = explicit_path or os.environ.get("HERMES_RELAY_SIDECAR_BIN")
    if override:
        p = Path(override)
        if not p.exists():
            raise FileNotFoundError(f"HERMES_RELAY_SIDECAR_BIN not found: {p}")
        return p

    if cache_dir is not None:
        base_dir = Path(cache_dir)
    else:
        hermes_home = os.environ.get("HERMES_HOME", "").strip()
        root = Path(hermes_home) if hermes_home else (Path.home() / ".hermes")
        base_dir = root / "relay" / "bin"
    target_dir = base_dir / f"v{PLUGIN_VERSION}"
    cached = target_dir / sidecar_asset_name()
    if cached.exists():
        return cached
    return download_sidecar_with_fallback(target_dir)
