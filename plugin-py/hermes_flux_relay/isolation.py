"""Hermes plugins.isolation detection, pre-collapse safe YAML parsing, and host-mode diagnostics."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

_logger = logging.getLogger(__name__)

HOST_PROCESS_ENV = "HERMES_PLUGIN_HOST_PROCESS"
ISOLATION_IN_PROCESS = "in_process"
ISOLATION_HOST = "host"
ISOLATION_INDETERMINATE = "indeterminate"

STANDALONE_DOCTOR_CMD = "hermes-flux-relay doctor"
STANDALONE_STATUS_CMD = "hermes-flux-relay status"
MODULE_DOCTOR_CMD = (
    "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=<installed-plugin-dir> "
    "python3 -W ignore::RuntimeWarning:runpy -m hermes_flux_relay.cli doctor"
)
MODULE_STATUS_CMD = (
    "PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=<installed-plugin-dir> "
    "python3 -W ignore::RuntimeWarning:runpy -m hermes_flux_relay.cli status"
)

_ENV_INTERPOLATION_RE = re.compile(r"\$\{[^}]*\}")
_INLINE_KEY_VALUE_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(.*)$")


class PluginHostIsolationError(RuntimeError):
    """Raised inside register() when Hermes loads hermes-flux-relay in plugins.isolation: host."""


class _DuplicateYamlKeyError(ValueError):
    """Internal sentinel raised before YAML mapping collapse on duplicate keys."""


def is_running_in_plugin_host(env: Optional[Mapping[str, str]] = None) -> bool:
    """True when running inside a Hermes plugin-host child process (independent of config.yaml)."""
    env_map = os.environ if env is None else env
    return str(env_map.get(HOST_PROCESS_ENV) or "").strip() == "1"


def is_plugin_host_unsupported_error(exc: BaseException) -> bool:
    """True if *exc* is upstream PluginHostUnsupported (or matching host-isolation refusal)."""
    for cls in type(exc).__mro__:
        if cls.__name__ == "PluginHostUnsupported":
            return True
    if isinstance(exc, RuntimeError):
        msg = str(exc).lower()
        if "register_platform" in msg and (
            "plugin_host" in msg
            or "plugin-host" in msg
            or "plugin host" in msg
            or "isolation" in msg
            or "not supported in host" in msg
        ):
            return True
    return False


def format_host_isolation_remediation(hermes_home: Optional[Path] = None) -> str:
    """Return actionable remediation when plugins.isolation: host blocks platform registration."""
    cfg_hint = str(hermes_home / "config.yaml") if hermes_home is not None else "$HERMES_HOME/config.yaml"
    return (
        "hermes-flux-relay requires `plugins.isolation: in_process` because Hermes skips "
        "`register_platform` and `register_cli_command` in `plugins.isolation: host` mode. "
        f"Set `plugins:\\n  isolation: in_process` in {cfg_hint} and restart Hermes. "
        f"For diagnostics while in host mode, run `{STANDALONE_DOCTOR_CMD}` / `{STANDALONE_STATUS_CMD}` "
        f"or `{MODULE_DOCTOR_CMD}`."
    )


def _strip_yaml_comment_and_unquote(raw_val: str) -> Tuple[Optional[str], Optional[str]]:
    """Strip unquoted YAML comments and unquote simple scalars; reject unsupported YAML constructs."""
    val = raw_val.strip()
    if not val:
        return "", None
    if val[0] in ("{", "}", "[", "]", "|", ">", "&", "*", "!", "?"):
        return None, "unsupported_yaml_syntax"
    if val[0] in ('"', "'"):
        quote = val[0]
        idx = 1
        out_chars: list[str] = []
        escaped = False
        closed = False
        while idx < len(val):
            ch = val[idx]
            if quote == '"' and escaped:
                out_chars.append(ch)
                escaped = False
                idx += 1
                continue
            if quote == '"' and ch == "\\":
                escaped = True
                idx += 1
                continue
            if ch == quote:
                if quote == "'" and idx + 1 < len(val) and val[idx + 1] == "'":
                    out_chars.append("'")
                    idx += 2
                    continue
                closed = True
                idx += 1
                break
            out_chars.append(ch)
            idx += 1
        if not closed:
            return None, "unclosed_quote"
        trailing = val[idx:].strip()
        if trailing and not trailing.startswith("#"):
            return None, "trailing_tokens"
        return "".join(out_chars), None
    # Unquoted scalar: strip comment preceded by whitespace or leading '#'
    if val.startswith("#"):
        return "", None
    parts = re.split(r"\s+#", val, maxsplit=1)
    cleaned = parts[0].strip()
    if any(ch in cleaned for ch in ("{", "}", "[", "]")) or cleaned in ("|", ">", "|-", ">-", "|+", ">+"):
        return None, "unsupported_yaml_syntax"
    return cleaned, None


def _normalize_isolation_scalar(raw_val: Any) -> Tuple[str, Optional[str], Optional[str]]:
    """Normalize parsed isolation value into (mode, reason, warning)."""
    if raw_val is None:
        return ISOLATION_IN_PROCESS, None, None
    if not isinstance(raw_val, str):
        return ISOLATION_INDETERMINATE, "non_string_isolation", None
    text = raw_val.strip()
    if not text:
        return ISOLATION_IN_PROCESS, None, None
    if _ENV_INTERPOLATION_RE.search(text):
        return ISOLATION_INDETERMINATE, "unresolved_env_interpolation", None
    lowered = text.lower()
    if lowered == ISOLATION_IN_PROCESS:
        return ISOLATION_IN_PROCESS, None, None
    if lowered == ISOLATION_HOST:
        return ISOLATION_HOST, "configured_host", None
    # Upstream C plugin_isolation.py:150-154 warns and defaults to in_process on unknown literal mode.
    warning = f"Unknown plugins.isolation value {text!r}; defaulting to {ISOLATION_IN_PROCESS!r}."
    _logger.warning("%s", warning)
    return ISOLATION_IN_PROCESS, "unknown_mode_defaulted", warning


def _parse_plugins_isolation_pyyaml(text: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Parse plugins.isolation with PyYAML SafeLoader rejecting duplicate keys pre-collapse."""
    import yaml  # type: ignore[import-untyped]

    class _StrictUniqueKeySafeLoader(yaml.SafeLoader):
        pass

    def _construct_mapping_unique(
        loader: Any,
        node: Any,
        deep: bool = False,
    ) -> Dict[Any, Any]:
        mapping: Dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                if key in mapping:
                    raise _DuplicateYamlKeyError(f"Duplicate YAML key: {key!r}")
            except TypeError:
                raise _DuplicateYamlKeyError("Unhashable YAML mapping key") from None
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    _StrictUniqueKeySafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping_unique,
    )

    try:
        docs = list(yaml.load_all(text, Loader=_StrictUniqueKeySafeLoader))
    except _DuplicateYamlKeyError:
        return ISOLATION_INDETERMINATE, "duplicate_yaml_key", None
    except Exception:  # noqa: BLE001
        return ISOLATION_INDETERMINATE, "yaml_parse_error", None

    if len(docs) > 1:
        return ISOLATION_INDETERMINATE, "multi_document_yaml", None
    if not docs or docs[0] is None:
        return ISOLATION_IN_PROCESS, None, None
    doc = docs[0]
    if not isinstance(doc, dict):
        return ISOLATION_INDETERMINATE, "non_mapping_root", None
    plugins_val = doc.get("plugins")
    if plugins_val is None:
        return ISOLATION_IN_PROCESS, None, None
    if not isinstance(plugins_val, dict):
        return ISOLATION_INDETERMINATE, "non_mapping_plugins", None
    return _normalize_isolation_scalar(plugins_val.get("isolation"))


def _parse_plugins_isolation_stdlib(text: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Conservative pure-stdlib YAML subset parser; returns indeterminate on any ambiguity."""
    if "\t" in text:
        return ISOLATION_INDETERMINATE, "tab_indentation", None

    lines = text.splitlines()
    doc_markers = 0
    saw_content = False
    root_indent: Optional[int] = None
    plugins_count = 0
    in_plugins = False
    plugins_child_indent: Optional[int] = None
    awaiting_isolation_scalar = False
    isolation_scalar_indent: Optional[int] = None
    isolation_count = 0
    isolation_raw: Optional[str] = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "---" or stripped.startswith("--- "):
            doc_markers += 1
            if doc_markers > 1 or saw_content:
                return ISOLATION_INDETERMINATE, "multi_document_yaml", None
            continue
        if stripped == "...":
            if saw_content:
                doc_markers += 1
            continue
        saw_content = True

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if stripped.startswith(("{", "[", "?", "&", "*", "!")):
            return ISOLATION_INDETERMINATE, "unsupported_yaml_syntax", None

        if root_indent is None:
            root_indent = indent
        elif indent < root_indent:
            return ISOLATION_INDETERMINATE, "inconsistent_root_indentation", None

        if awaiting_isolation_scalar:
            if plugins_child_indent is not None and indent > plugins_child_indent:
                if isolation_scalar_indent is not None:
                    # Multi-line scalar continuation is ambiguous -> fail safe
                    return ISOLATION_INDETERMINATE, "multiline_isolation_scalar", None
                if ":" in stripped or stripped.startswith("-"):
                    return ISOLATION_INDETERMINATE, "non_scalar_isolation_continuation", None
                val_clean, err = _strip_yaml_comment_and_unquote(stripped)
                if err is not None:
                    return ISOLATION_INDETERMINATE, err, None
                isolation_scalar_indent = indent
                if val_clean is not None and val_clean.lower() in ("null", "~"):
                    isolation_raw = None
                else:
                    isolation_raw = val_clean
                continue
            awaiting_isolation_scalar = False
            isolation_scalar_indent = None

        if indent == root_indent:
            in_plugins = False
            plugins_child_indent = None
            m = _INLINE_KEY_VALUE_RE.match(stripped)
            if not m:
                if stripped.startswith("-"):
                    return ISOLATION_INDETERMINATE, "non_mapping_root", None
                return ISOLATION_INDETERMINATE, "yaml_parse_error", None
            key = m.group(1)
            rest = m.group(2)
            if key == "plugins":
                plugins_count += 1
                if plugins_count > 1:
                    return ISOLATION_INDETERMINATE, "duplicate_plugins_key", None
                val_clean, err = _strip_yaml_comment_and_unquote(rest)
                if err is not None:
                    return ISOLATION_INDETERMINATE, err, None
                if val_clean:
                    if val_clean.lower() in ("null", "~"):
                        continue
                    return ISOLATION_INDETERMINATE, "inline_plugins_value", None
                in_plugins = True
                continue
            # Reject anchors/aliases/flow markers anywhere to stay conservative
            if any(tok in rest for tok in ("&", "*", "<<:")):
                return ISOLATION_INDETERMINATE, "unsupported_yaml_syntax", None
            continue

        if in_plugins:
            if plugins_child_indent is None:
                plugins_child_indent = indent
            if indent < plugins_child_indent:
                return ISOLATION_INDETERMINATE, "inconsistent_indentation", None
            if indent > plugins_child_indent:
                # Deeper nested mapping under another plugins.* key
                continue
            m = _INLINE_KEY_VALUE_RE.match(stripped)
            if not m:
                return ISOLATION_INDETERMINATE, "yaml_parse_error", None
            sub_key = m.group(1)
            sub_rest = m.group(2)
            if sub_key == "isolation":
                isolation_count += 1
                if isolation_count > 1:
                    return ISOLATION_INDETERMINATE, "duplicate_isolation_key", None
                val_clean, err = _strip_yaml_comment_and_unquote(sub_rest)
                if err is not None:
                    return ISOLATION_INDETERMINATE, err, None
                if val_clean == "" and not sub_rest.strip().startswith(('"', "'")):
                    awaiting_isolation_scalar = True
                    isolation_scalar_indent = None
                    isolation_raw = None
                elif val_clean is not None and val_clean.lower() in ("null", "~"):
                    isolation_raw = None
                else:
                    isolation_raw = val_clean
            elif any(tok in sub_rest for tok in ("&", "*")):
                return ISOLATION_INDETERMINATE, "unsupported_yaml_syntax", None

    if isolation_count == 0:
        return ISOLATION_IN_PROCESS, None, None
    return _normalize_isolation_scalar(isolation_raw)


def inspect_plugins_isolation(
    hermes_home: Optional[str | Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    force_stdlib: bool = False,
    read_trusted_fn: Optional[Callable[[Path, Tuple[str, ...]], Any]] = None,
) -> Dict[str, Any]:
    """Inspect configured plugins.isolation and runtime host status without mutating state."""
    from .state import read_trusted_local_file, resolve_hermes_home_dir

    runtime_hosted = is_running_in_plugin_host(env=env)
    home = resolve_hermes_home_dir(hermes_home, env=env)
    cfg_path = home / "config.yaml"
    reader = read_trusted_fn or read_trusted_local_file
    res = reader(home, ("config.yaml",))

    if res.status == "missing":
        mode = ISOLATION_IN_PROCESS
        reason: Optional[str] = None
        warning: Optional[str] = None
        parser_used = "none"
    elif res.status != "ok" or res.data is None:
        mode = ISOLATION_INDETERMINATE
        reason = res.reason or f"config_{res.status}"
        warning = (
            f"Unable to safely read {cfg_path} ({reason}); "
            "verify config.yaml permissions, symlinks, and syntax."
        )
        parser_used = "none"
    else:
        try:
            text = res.data.decode("utf-8")
        except UnicodeDecodeError:
            mode = ISOLATION_INDETERMINATE
            reason = "invalid_utf8"
            warning = f"Unable to decode {cfg_path} as UTF-8."
            parser_used = "none"
        else:
            use_pyyaml = False
            if not force_stdlib:
                try:
                    import yaml  # noqa: F401  # type: ignore[import-untyped]

                    use_pyyaml = True
                except ImportError:
                    use_pyyaml = False
            if use_pyyaml:
                mode, reason, warning = _parse_plugins_isolation_pyyaml(text)
                parser_used = "pyyaml"
            else:
                mode, reason, warning = _parse_plugins_isolation_stdlib(text)
                parser_used = "stdlib"

    supported = mode == ISOLATION_IN_PROCESS and not runtime_hosted
    if mode == ISOLATION_HOST and warning is None:
        warning = format_host_isolation_remediation(home)
    elif mode == ISOLATION_INDETERMINATE and warning is None:
        warning = (
            f"Could not determine plugins.isolation from {cfg_path} ({reason}); "
            f"ensure `plugins.isolation: in_process` is explicitly configured."
        )
    elif runtime_hosted and warning is None:
        warning = format_host_isolation_remediation(home)

    return {
        "configuredMode": mode,
        "supported": supported,
        "runtimeHosted": runtime_hosted,
        "reason": reason,
        "warning": warning,
        "configPath": str(cfg_path),
        "parserUsed": parser_used,
    }


def detect_configured_plugins_isolation(
    hermes_home: Optional[str | Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    force_stdlib: bool = False,
    read_trusted_fn: Optional[Callable[[Path, Tuple[str, ...]], Any]] = None,
) -> str:
    """Return configured plugins.isolation mode: 'in_process', 'host', or 'indeterminate'."""
    return str(
        inspect_plugins_isolation(
            hermes_home=hermes_home,
            env=env,
            force_stdlib=force_stdlib,
            read_trusted_fn=read_trusted_fn,
        )["configuredMode"]
    )
