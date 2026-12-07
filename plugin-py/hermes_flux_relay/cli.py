"""Standalone and plugin CLI (`hermes-relay`) with secret-safe enrollment."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO

from .bootstrap import detect_platform_triple, sidecar_asset_name
from .pkce import compute_canonical_pkce_challenge

_SECRET_PATTERN = re.compile(r"(hf_pre_[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._-]+)")


def redact_secrets(text: str) -> str:
    return _SECRET_PATTERN.sub("[REDACTED]", text)


def read_auth_key_safe(
    *,
    auth_key_stdin: bool,
    auth_key_file: Optional[str],
    stdin: TextIO = sys.stdin,
) -> str:
    if auth_key_stdin:
        key = stdin.read().strip()
        if not key:
            raise ValueError("Empty pre-auth key on stdin")
        return key
    if auth_key_file:
        p = Path(auth_key_file)
        key = p.read_text(encoding="utf-8").strip()
        # Immediately unlink single-use key file so secret does not linger on disk
        p.unlink(missing_ok=True)
        if not key:
            raise ValueError("Empty pre-auth key file")
        return key
    raise ValueError("Must provide --auth-key-stdin or --auth-key-file (raw CLI arg forbidden)")


def _http_json(url: str, method: str = "GET", body: Optional[Dict[str, Any]] = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hermes-relay", description="Hermes Flux Relay CLI")
    parser.add_argument(
        "--control-plane",
        default=os.environ.get("HERMES_RELAY_CONTROL_PLANE_URL", "http://127.0.0.1:8787"),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_login = sub.add_parser("login", help="Start PKCE device pairing")
    p_login.add_argument("--instance-id", required=True)
    p_login.add_argument("--gw-pub-key-hex", required=True)
    p_login.add_argument("--redirect-uri", default="http://127.0.0.1:4321/cb")

    p_up = sub.add_parser("up", help="Enroll headless node via pre-auth key")
    p_up.add_argument("--instance-id", required=True)
    p_up.add_argument("--gw-pub-key-hex", required=True)
    p_up.add_argument("--gw-identity-pub-key-hex", required=True)
    p_up.add_argument("--auth-key-stdin", action="store_true")
    p_up.add_argument("--auth-key-file", default=None)

    sub.add_parser("status", help="Show local relay platform & binary status")

    p_dev = sub.add_parser("devices", help="List authorized devices")
    p_dev.add_argument("--instance-id", required=True)

    p_rev = sub.add_parser("revoke", help="Revoke an authorized device")
    p_rev.add_argument("--instance-id", required=True)
    p_rev.add_argument("--device-id", required=True)
    return parser


def run_cli(
    argv: Optional[List[str]] = None,
    *,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    http_json: Callable[..., Any] = _http_json,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    base = args.control_plane.rstrip("/")

    if args.command == "status":
        triple = detect_platform_triple()
        stdout.write(
            json.dumps({"platform": triple, "asset": sidecar_asset_name(triple)}) + "\n"
        )
        return 0

    if args.command == "login":
        verifier = secrets.token_urlsafe(32)
        challenge = compute_canonical_pkce_challenge(
            verifier, bytes.fromhex(args.gw_pub_key_hex)
        )
        resp = http_json(
            f"{base}/v1/oauth/authorize",
            method="POST",
            body={
                "client_id": "hermes-relay-cli",
                "redirect_uri": args.redirect_uri,
                "code_challenge": challenge,
                "state": secrets.token_urlsafe(12),
                "instance_id": args.instance_id,
                "gw_pub_key_hex": args.gw_pub_key_hex,
            },
        )
        stdout.write(json.dumps({"verifyUrl": resp.get("verifyUrl"), "requestId": resp.get("requestId")}) + "\n")
        return 0

    if args.command == "up":
        pre_auth_key = read_auth_key_safe(
            auth_key_stdin=args.auth_key_stdin,
            auth_key_file=args.auth_key_file,
            stdin=stdin,
        )
        resp = http_json(
            f"{base}/v1/auth/pre-auth-keys/exchange",
            method="POST",
            body={
                "pre_auth_key": pre_auth_key,
                "instance_id": args.instance_id,
                "gw_pub_key_hex": args.gw_pub_key_hex,
                "gw_identity_pub_key_hex": args.gw_identity_pub_key_hex,
            },
        )
        stdout.write(redact_secrets(json.dumps({"ok": resp.get("ok"), "instanceId": resp.get("instanceId")})) + "\n")
        return 0

    if args.command == "devices":
        resp = http_json(f"{base}/v1/instances/{args.instance_id}/devices", method="GET")
        stdout.write(json.dumps(resp) + "\n")
        return 0

    if args.command == "revoke":
        resp = http_json(
            f"{base}/v1/instances/{args.instance_id}/devices/{args.device_id}/revoke",
            method="POST",
            body={},
        )
        stdout.write(json.dumps(resp) + "\n")
        return 0

    return 1


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
