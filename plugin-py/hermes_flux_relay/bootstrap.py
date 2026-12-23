"""Platform auto-selection, mirror fallback, and Ed25519 SHA256SUMS.sig verification."""

from __future__ import annotations

import hashlib
import logging
import os
import platform
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .state import PLUGIN_VERSION, is_loopback_hostname, read_bounded, resolve_hermes_home_dir

_logger = logging.getLogger(__name__)
_SEMVER_DIR_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")

# Default release Ed25519 verifying key (32-byte raw hex; overrideable via env/arg in tests)
DEFAULT_RELEASE_ED25519_PUB_HEX = (
    "6b3ace875d45b6c83bb9eaf47fc0b7f2e870be3894c3ef72c15a83ec589c8d66"
)

# Release tag whose prebuilt, attested sidecar binaries are promoted verbatim into the
# complete v{PLUGIN_VERSION} release so SHA-256 digests stay locked to reviewed source.
# Empty until v0.1.16-pre.1 builds the hardened v0.1.16 sidecar binaries; then set to
# "v0.1.16-pre.1" alongside the 5 freshly built SHA-256 digests below before tagging v0.1.16.
SIDECAR_PROMOTION_SOURCE_TAG = ""

# Source-pinned per-platform SHA-256 checksums for the sidecar helper binary.
# Enforced alongside Ed25519 SHA256SUMS.sig verification (Hermes Catalog Rule 17)
# so a binary for a reviewed plugin commit cannot be replaced post-review.
PINNED_SIDECAR_SHA256: dict[str, str] = {
    "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl": (
        "c1742e5cb30bc4eed473bb81bdc82da2bb8f1a110e2daff387fa2646e1f616fc"
    ),
    "hermes-flux-relay-sidecar-aarch64-unknown-linux-musl": (
        "4b827109ee18a87915a1ad72fb02ef1a607ed5dbe88726e6075d8d4d246ab748"
    ),
    "hermes-flux-relay-sidecar-x86_64-apple-darwin": (
        "7c61478f65c09fe4a1b6c7f1c4e768fd1b6dd3324359249e6a3f8a2f882993bd"
    ),
    "hermes-flux-relay-sidecar-aarch64-apple-darwin": (
        "320f47eb36a5c605c0631ffa3b82b43d3367e11e591d2da6ccdfca9550993bce"
    ),
    "hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe": (
        "b464e5d63d7360889a2f7241a7cd207c797de1b39c97225895f182a18900a726"
    ),
}

DEFAULT_MIRRORS = (
    f"https://www.hermesflux.com/releases/relay/v{PLUGIN_VERSION}",
    f"https://github.com/heyhongbro/hermes-flux-relay-plugin/releases/download/v{PLUGIN_VERSION}",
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


def get_pinned_sidecar_sha256(
    asset_name: str,
    pinned_checksums: Optional[Mapping[str, str]] = None,
) -> str:
    table = PINNED_SIDECAR_SHA256 if pinned_checksums is None else pinned_checksums
    raw = table.get(asset_name)
    if not isinstance(raw, str):
        raise ValueError(f"No pinned SHA-256 checksum configured for {asset_name}")
    norm = raw.strip().lower()
    if len(norm) != 64 or any(ch not in "0123456789abcdef" for ch in norm):
        raise ValueError(f"Invalid pinned SHA-256 checksum for {asset_name}")
    return norm


def verify_binary_checksum(
    binary_path: Path,
    sums_text: str,
    asset_name: str,
    *,
    expected_sha256: Optional[str] = None,
) -> str:
    expected = parse_expected_sha256(sums_text, asset_name)
    if expected_sha256 is not None:
        pinned = expected_sha256.strip().lower()
        if expected != pinned:
            raise ValueError(
                f"SHA256SUMS digest mismatch against pinned SHA-256 for {asset_name}: "
                f"pinned {pinned}, sums {expected}"
            )
    digest = hashlib.sha256(binary_path.read_bytes()).hexdigest().lower()
    if digest != expected:
        raise ValueError(
            f"SHA-256 checksum mismatch for {asset_name}: expected {expected}, got {digest}"
        )
    if expected_sha256 is not None and digest != expected_sha256.strip().lower():
        raise ValueError(
            f"Binary SHA-256 mismatch against pinned checksum for {asset_name}: "
            f"pinned {expected_sha256.strip().lower()}, got {digest}"
        )
    return digest


class SidecarIntegrityError(RuntimeError):
    """Raised when a sidecar artifact fails pinned SHA-256 or Ed25519 signature checks."""


MAX_SIDECAR_DOWNLOAD_BYTES = 64 * 1024 * 1024


def _validate_download_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported sidecar download URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("Sidecar download URL must include a non-empty hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Sidecar download URL must not contain embedded credentials")
    if scheme == "http" and not is_loopback_hostname(parsed.hostname):
        raise ValueError(f"Non-loopback HTTP sidecar download URL rejected (use https://): {parsed.hostname!r}")
    return parsed


class _HttpOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allows safe HTTPS redirects (e.g. GitHub Releases CDN) while blocking downgrades and loopback SSRF."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        try:
            orig = urllib.parse.urlparse(req.full_url)
            dest = _validate_download_url(newurl)
            if orig.scheme.lower() == "https" and dest.scheme.lower() != "https":
                raise ValueError("Refused HTTPS-to-HTTP downgrade redirect during sidecar download")
            if not is_loopback_hostname(orig.hostname) and is_loopback_hostname(dest.hostname):
                raise ValueError("Refused remote-to-loopback redirect during sidecar download")
        except ValueError:
            if fp is not None and hasattr(fp, "close"):
                try:
                    fp.close()
                except Exception:  # noqa: BLE001
                    pass
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _default_fetch(url: str, *, max_bytes: int = MAX_SIDECAR_DOWNLOAD_BYTES) -> bytes:
    parsed = _validate_download_url(url)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"hermes-flux-relay-cli/{PLUGIN_VERSION}"},
    )
    handlers: list[Any] = [_HttpOnlyRedirectHandler()]
    if is_loopback_hostname(parsed.hostname):
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=60) as resp:  # noqa: S310
        return read_bounded(resp, max_bytes)


def download_sidecar_with_fallback(
    dest_dir: Path,
    asset_name: Optional[str] = None,
    mirrors: Optional[Iterable[str]] = None,
    ed25519_pub_bytes: Optional[bytes] = None,
    fetcher: Callable[[str], bytes] = _default_fetch,
    pinned_checksums: Optional[Mapping[str, str]] = None,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = asset_name or sidecar_asset_name()
    pinned_sha256 = get_pinned_sidecar_sha256(name, pinned_checksums)
    resolved_mirrors = resolve_mirrors(mirrors)
    last_err: Optional[Exception] = None
    integrity_failed = False

    for base in resolved_mirrors:
        base_clean = base.rstrip("/")
        tmp_path = dest_dir / f"{name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        try:
            sums_bytes = fetcher(f"{base_clean}/SHA256SUMS")
            sig_bytes = fetcher(f"{base_clean}/SHA256SUMS.sig")
            verify_sha256sums_signature(sums_bytes, sig_bytes, ed25519_pub_bytes)
            sums_text = sums_bytes.decode("utf-8")
            sums_expected = parse_expected_sha256(sums_text, name)
            if sums_expected != pinned_sha256:
                raise SidecarIntegrityError(
                    f"SHA256SUMS entry for {name} does not match pinned SHA-256: "
                    f"pinned {pinned_sha256}, sums {sums_expected}"
                )
            bin_bytes = fetcher(f"{base_clean}/{name}")
            final_path = dest_dir / name
            tmp_path.write_bytes(bin_bytes)
            verify_binary_checksum(tmp_path, sums_text, name, expected_sha256=pinned_sha256)
            tmp_path.replace(final_path)
            if os.name != "nt":
                os.chmod(final_path, 0o755)
            return final_path
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if isinstance(exc, (SidecarIntegrityError, ValueError)):
                integrity_failed = True
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            continue

    err_cls = SidecarIntegrityError if integrity_failed else RuntimeError
    raise err_cls(f"Failed to download verified sidecar from all mirrors: {last_err}")


def resolve_sidecar_cache_base_dir(cache_dir: Optional[Path] = None) -> Path:
    if cache_dir is not None:
        return Path(cache_dir)
    return resolve_hermes_home_dir() / "relay" / "bin"


def _parse_semver_dir_name(name: str) -> Optional[tuple[int, int, int, int, str]]:
    match = _SEMVER_DIR_RE.match(name.strip())
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre = match.group(4) or ""
    # Stable releases (pre == "") sort higher than prereleases of the same numeric tuple.
    return (major, minor, patch, 1 if not pre else 0, pre)


def find_latest_cached_sidecar_binary(
    base_dir: Path,
    asset_name: Optional[str] = None,
    *,
    max_version_exclusive: Optional[str] = None,
) -> Optional[Path]:
    if not base_dir.is_dir():
        return None
    name = asset_name or sidecar_asset_name()
    max_parsed = _parse_semver_dir_name(max_version_exclusive) if max_version_exclusive else None
    candidates: list[tuple[tuple[int, int, int, int, str], Path]] = []
    try:
        entries = list(base_dir.iterdir())
    except OSError:
        return None
    for entry in entries:
        if not entry.is_dir():
            continue
        parsed = _parse_semver_dir_name(entry.name)
        if parsed is None:
            continue
        if max_parsed is not None and parsed >= max_parsed:
            continue
        cand = entry / name
        if cand.name.endswith(".tmp") or not cand.is_file():
            continue
        if os.name != "nt" and not os.access(cand, os.X_OK):
            continue
        candidates.append((parsed, cand))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def is_target_sidecar_binary(
    bin_path: Path,
    cache_dir: Optional[Path] = None,
) -> bool:
    base_dir = resolve_sidecar_cache_base_dir(cache_dir)
    expected = base_dir / f"v{PLUGIN_VERSION}" / sidecar_asset_name()
    try:
        return bin_path.resolve(strict=False) == expected.resolve(strict=False)
    except OSError:
        return bin_path == expected


def resolve_sidecar_binary(
    explicit_path: Optional[str] = None,
    cache_dir: Optional[Path] = None,
    *,
    allow_stale_fallback: bool = False,
) -> Path:
    override = explicit_path or os.environ.get("HERMES_RELAY_SIDECAR_BIN")
    if override:
        p = Path(override)
        if not p.exists():
            raise FileNotFoundError(f"HERMES_RELAY_SIDECAR_BIN not found: {p}")
        return p

    base_dir = resolve_sidecar_cache_base_dir(cache_dir)
    target_dir = base_dir / f"v{PLUGIN_VERSION}"
    asset = sidecar_asset_name()
    cached = target_dir / asset
    cached_target_tampered = False
    if cached.is_file():
        pinned = get_pinned_sidecar_sha256(asset)
        actual = hashlib.sha256(cached.read_bytes()).hexdigest().lower()
        if actual == pinned:
            if os.name != "nt" and not os.access(cached, os.X_OK):
                try:
                    os.chmod(cached, 0o755)
                except OSError:
                    pass
            return cached
        cached_target_tampered = True
        _logger.warning(
            "Cached sidecar %s failed pinned SHA-256 check (expected %s, got %s); removing and re-downloading",
            cached,
            pinned,
            actual,
        )
        try:
            cached.unlink(missing_ok=True)
        except OSError as exc:
            raise SidecarIntegrityError(
                f"Cached sidecar {cached} failed pinned SHA-256 check and could not be removed: {exc}"
            ) from exc
    try:
        return download_sidecar_with_fallback(target_dir)
    except SidecarIntegrityError:
        raise
    except Exception as exc:
        if allow_stale_fallback and not cached_target_tampered:
            fallback = find_latest_cached_sidecar_binary(
                base_dir,
                max_version_exclusive=PLUGIN_VERSION,
            )
            if fallback is not None:
                _logger.warning(
                    "Failed to download sidecar v%s (%s); falling back to cached sidecar %s",
                    PLUGIN_VERSION,
                    exc,
                    fallback,
                )
                return fallback
        raise
