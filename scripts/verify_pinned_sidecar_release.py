#!/usr/bin/env python3
"""Whole-package release gate and sidecar promotion mode helper for hermes-flux-relay."""

from __future__ import annotations

import argparse
import ast
import hashlib
import re
import sys
from pathlib import Path
from typing import Mapping, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_PY_ROOT = REPO_ROOT / "plugin-py"
BOOTSTRAP_PY_PATH = PLUGIN_PY_ROOT / "hermes_flux_relay" / "bootstrap.py"

_STABLE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
_PRERELEASE_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-(pre|rc|alpha|beta)\.[0-9A-Za-z.-]+$")
EXPECTED_SIDECAR_ASSETS = frozenset(
    {
        "hermes-flux-relay-sidecar-x86_64-unknown-linux-musl",
        "hermes-flux-relay-sidecar-aarch64-unknown-linux-musl",
        "hermes-flux-relay-sidecar-x86_64-apple-darwin",
        "hermes-flux-relay-sidecar-aarch64-apple-darwin",
        "hermes-flux-relay-sidecar-x86_64-pc-windows-msvc.exe",
    }
)


def read_promotion_source_tag_stdlib(bootstrap_path: Path = BOOTSTRAP_PY_PATH) -> str:
    """Read SIDECAR_PROMOTION_SOURCE_TAG via stdlib AST so detect-mode needs no third-party deps."""
    tree = ast.parse(bootstrap_path.read_text(encoding="utf-8"), filename=str(bootstrap_path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SIDECAR_PROMOTION_SOURCE_TAG":
                    val = ast.literal_eval(node.value)
                    if not isinstance(val, str):
                        raise ValueError("SIDECAR_PROMOTION_SOURCE_TAG must be a string literal")
                    return val.strip()
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == "SIDECAR_PROMOTION_SOURCE_TAG":
                if node.value is None:
                    return ""
                val = ast.literal_eval(node.value)
                if not isinstance(val, str):
                    raise ValueError("SIDECAR_PROMOTION_SOURCE_TAG must be a string literal")
                return val.strip()
    raise ValueError(f"SIDECAR_PROMOTION_SOURCE_TAG not found in {bootstrap_path}")


def _normalize_pep440_version(raw_version: str) -> str:
    clean = raw_version.strip().lstrip("vV")
    m = re.match(r"^(\d+\.\d+\.\d+)-(pre|alpha|a|beta|b|rc)\.(\d+)$", clean)
    if not m:
        return clean
    base, label, num = m.group(1), m.group(2), m.group(3)
    if label in ("alpha", "a"):
        return f"{base}a{num}"
    if label in ("beta", "b"):
        return f"{base}b{num}"
    if label == "rc":
        return f"{base}rc{num}"
    # setuptools normalizes -pre.N as rcN or aN depending on version; allow matching base+pre below
    return f"{base}rc{num}"


def _version_matches_python_dist_name(filename: str, expected_version: str) -> bool:
    norm_exact = expected_version.strip().lstrip("vV")
    pep440 = _normalize_pep440_version(norm_exact)
    base_match = re.match(r"^(\d+\.\d+\.\d+)-pre\.(\d+)$", norm_exact)
    accepted_versions = {norm_exact, pep440}
    if base_match:
        base, num = base_match.group(1), base_match.group(2)
        accepted_versions.update({f"{base}a{num}", f"{base}b{num}", f"{base}rc{num}", f"{base}.dev{num}"})
    return any(
        filename.startswith(f"hermes_flux_relay-{v}-") or filename == f"hermes_flux_relay-{v}.tar.gz"
        for v in accepted_versions
    )


def classify_release_mode(
    tag: str,
    *,
    promotion_source_tag: Optional[str] = None,
) -> dict[str, str]:
    clean_tag = tag.strip()
    source_tag = (
        read_promotion_source_tag_stdlib() if promotion_source_tag is None else promotion_source_tag
    ).strip()

    if source_tag and not (_STABLE_TAG_RE.match(source_tag) or _PRERELEASE_TAG_RE.match(source_tag)):
        raise ValueError(f"Invalid SIDECAR_PROMOTION_SOURCE_TAG: {source_tag!r}")

    if _STABLE_TAG_RE.match(clean_tag):
        if not source_tag:
            raise ValueError(
                f"Stable release tag {clean_tag!r} requires non-empty SIDECAR_PROMOTION_SOURCE_TAG "
                "(build a prerelease tag like vX.Y.Z-pre.1 first, then pin its 5 SHA-256 digests)"
            )
        if source_tag == clean_tag:
            raise ValueError(
                f"SIDECAR_PROMOTION_SOURCE_TAG ({source_tag!r}) cannot equal the release tag being built ({clean_tag!r})"
            )
        is_prerelease = "false"
        channel = "stable"
        sidecar_mode = "promote"
    elif _PRERELEASE_TAG_RE.match(clean_tag):
        is_prerelease = "true"
        channel = "prerelease"
        sidecar_mode = "build"
    elif not clean_tag:
        is_prerelease = "true"
        channel = "dispatch"
        sidecar_mode = "build"
    else:
        raise ValueError(
            f"Invalid release tag {clean_tag!r}. Expected vX.Y.Z or vX.Y.Z-pre.N"
        )

    return {
        "is_prerelease": is_prerelease,
        "channel": channel,
        "sidecar_mode": sidecar_mode,
        "source_tag": source_tag,
    }


def verify_release_artifacts(
    artifacts_dir: Path,
    *,
    pinned_checksums: Optional[Mapping[str, str]] = None,
    ed25519_pub_hex: Optional[str] = None,
    require_sig: bool = True,
    require_python_dist: bool = True,
    verify_pinned_match: bool = True,
    expected_tag: Optional[str] = None,
) -> None:
    """Validate that a release directory is a complete, checksum-pinned whole package."""
    if str(PLUGIN_PY_ROOT) not in sys.path:
        sys.path.insert(0, str(PLUGIN_PY_ROOT))
    from hermes_flux_relay.bootstrap import (
        DEFAULT_RELEASE_ED25519_PUB_HEX,
        PINNED_SIDECAR_SHA256,
        parse_expected_sha256,
        verify_sha256sums_signature,
    )
    from hermes_flux_relay.state import PLUGIN_VERSION

    root = Path(artifacts_dir)
    if not root.is_dir():
        raise ValueError(f"Artifacts directory does not exist: {root}")

    if expected_tag:
        clean_tag = expected_tag.strip()
        expected_ver = clean_tag.lstrip("vV")
        if _PRERELEASE_TAG_RE.match(clean_tag):
            base_ver = expected_ver.split("-", 1)[0]
            if PLUGIN_VERSION not in (expected_ver, base_ver):
                raise ValueError(
                    f"Prerelease tag {clean_tag!r} does not match PLUGIN_VERSION ({PLUGIN_VERSION!r})"
                )
            dist_expected_ver = PLUGIN_VERSION
        else:
            if expected_ver != PLUGIN_VERSION:
                raise ValueError(
                    f"Release tag {clean_tag!r} does not match PLUGIN_VERSION ({PLUGIN_VERSION!r})"
                )
            dist_expected_ver = expected_ver
    else:
        dist_expected_ver = None

    pins = PINNED_SIDECAR_SHA256 if pinned_checksums is None else pinned_checksums
    if set(pins.keys()) != EXPECTED_SIDECAR_ASSETS:
        missing = sorted(EXPECTED_SIDECAR_ASSETS - set(pins.keys()))
        extra = sorted(set(pins.keys()) - EXPECTED_SIDECAR_ASSETS)
        raise ValueError(
            f"PINNED_SIDECAR_SHA256 must define all 5 supported platform sidecar binaries "
            f"(missing={missing}, extra={extra})"
        )

    sums_path = root / "SHA256SUMS"
    if not sums_path.is_file():
        raise ValueError(f"Missing SHA256SUMS in {root}")
    sums_bytes = sums_path.read_bytes()
    sums_text = sums_bytes.decode("utf-8")

    sig_path = root / "SHA256SUMS.sig"
    if require_sig:
        if not sig_path.is_file():
            raise ValueError(f"Missing SHA256SUMS.sig in {root}")
        pub_hex = (ed25519_pub_hex or DEFAULT_RELEASE_ED25519_PUB_HEX).strip()
        verify_sha256sums_signature(sums_bytes, sig_path.read_bytes(), bytes.fromhex(pub_hex))

    for asset_name, raw_pinned in sorted(pins.items()):
        asset_path = root / asset_name
        if not asset_path.is_file():
            raise ValueError(f"Missing sidecar binary in release package: {asset_name}")
        actual_sha = hashlib.sha256(asset_path.read_bytes()).hexdigest().lower()
        sums_sha = parse_expected_sha256(sums_text, asset_name)
        if actual_sha != sums_sha:
            raise ValueError(
                f"SHA256SUMS mismatch for {asset_name}: file={actual_sha}, sums={sums_sha}"
            )
        if verify_pinned_match:
            pinned_sha = raw_pinned.strip().lower()
            if actual_sha != pinned_sha:
                raise ValueError(
                    f"Pinned SHA-256 mismatch for {asset_name}: pinned={pinned_sha}, actual={actual_sha}"
                )

    if require_python_dist:
        wheels = [
            p
            for p in root.iterdir()
            if p.is_file() and p.name.startswith("hermes_flux_relay-") and p.name.endswith(".whl")
        ]
        sdists = [
            p
            for p in root.iterdir()
            if p.is_file()
            and p.name.startswith("hermes_flux_relay-")
            and p.name.endswith(".tar.gz")
        ]
        if not wheels:
            raise ValueError(f"Incomplete release package: missing Python wheel (.whl) in {root}")
        if not sdists:
            raise ValueError(f"Incomplete release package: missing Python sdist (.tar.gz) in {root}")
        if dist_expected_ver is not None:
            if not any(_version_matches_python_dist_name(p.name, dist_expected_ver) for p in wheels):
                raise ValueError(
                    f"Wheel filename does not match expected version {dist_expected_ver!r}: {[p.name for p in wheels]}"
                )
            if not any(_version_matches_python_dist_name(p.name, dist_expected_ver) for p in sdists):
                raise ValueError(
                    f"Sdist filename does not match expected version {dist_expected_ver!r}: {[p.name for p in sdists]}"
                )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Whole-package release gate for hermes-flux-relay")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mode = sub.add_parser("detect-mode", help="Emit release mode key=value lines for CI")
    p_mode.add_argument("--tag", default="", help="Git tag name (e.g. v0.1.16 or v0.2.0-pre.1)")

    p_verify = sub.add_parser("verify", help="Verify whole-package release artifacts")
    p_verify.add_argument("--artifacts-dir", required=True, help="Directory holding staged release files")
    p_verify.add_argument("--ed25519-pub-hex", default=None, help="Optional Ed25519 verifying key hex override")
    p_verify.add_argument("--require-sig", action="store_true", help="Require valid SHA256SUMS.sig")
    p_verify.add_argument("--require-python-dist", action="store_true", help="Require .whl and .tar.gz sdist")
    p_verify.add_argument("--expected-tag", default=None, help="Require PLUGIN_VERSION and dist files to match tag")
    p_verify.add_argument(
        "--skip-pinned-match",
        action="store_true",
        help="Skip matching against PINNED_SIDECAR_SHA256 (for prerelease source builds before pinning)",
    )

    args = parser.parse_args(argv)
    if args.cmd == "detect-mode":
        info = classify_release_mode(args.tag)
        for k, v in info.items():
            print(f"{k}={v}")
        return 0

    if args.cmd == "verify":
        verify_release_artifacts(
            Path(args.artifacts_dir),
            ed25519_pub_hex=args.ed25519_pub_hex,
            require_sig=bool(args.require_sig),
            require_python_dist=bool(args.require_python_dist),
            verify_pinned_match=not bool(args.skip_pinned_match),
            expected_tag=args.expected_tag,
        )
        print(f"OK: verified release artifacts in {args.artifacts_dir}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
