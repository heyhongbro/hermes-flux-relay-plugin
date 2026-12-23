#!/usr/bin/env python3
"""PR static test-quality & incremental branch coverage gate.

Uses Python stdlib (ast/tokenize) for static checks and `coverage` (with --branch)
for incremental line/branch coverage on changed files under plugin-py/hermes_flux_relay/.

Modes:
  --mode static    Diff-scoped checks:
                     - Python prod: no newly added `# pragma: no cover`, branch changes need Python tests
                     - Python tests: no forced sys.exit(0)/os._exit(0), no tautological asserts, no empty tests
                     - Rust prod: #[cfg(test)]-aware branch changes need Rust tests
  --mode coverage  Incremental line & branch coverage (>= min_line / min_branch)
  --mode all       Run both static and coverage
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent

PY_PROD_PREFIX = "plugin-py/hermes_flux_relay/"
PY_TEST_PREFIX = "plugin-py/tests/"
RUST_PROD_RE = re.compile(r"^(?:sidecar|protocol/rust)/src/.*\.rs$")
RUST_TEST_RE = re.compile(r"^(?:sidecar|protocol/rust)/tests/.*\.rs$")
PRAGMA_NO_COVER_RE = re.compile(r"pragma:\s*no\s+cover", re.IGNORECASE)
HELPER_NAME_RE = re.compile(r"^_?(?:assert|expect|verify|check|must|ensure)")
RUST_BRANCH_RE = re.compile(r"\b(?:if|else\s+if|match)\b|&&|\|\|")


@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule_id: str
    message: str


def to_posix(p: str) -> str:
    return p.replace("\\", "/")


def run_git(repo_root: Path, args: Sequence[str], allow_failure: bool = False) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
    )
    if res.returncode != 0 and not allow_failure:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return res


def resolve_base(repo_root: Path, base_arg: Optional[str], staged: bool) -> str:
    if staged:
        return "STAGED"
    if base_arg is not None:
        val = base_arg.strip()
        if not val:
            raise ValueError("--base value cannot be empty")
        return val
    env_base = (os.environ.get("GITHUB_BASE_REF") or os.environ.get("PR_BASE_REF") or "").strip()
    if env_base:
        candidates = [env_base] if env_base.startswith("origin/") else [f"origin/{env_base}", env_base]
        for ref in candidates:
            mb = run_git(repo_root, ["merge-base", "HEAD", ref], allow_failure=True)
            if mb.returncode == 0 and mb.stdout.strip():
                return mb.stdout.strip()
            rev = run_git(repo_root, ["rev-parse", "--verify", ref], allow_failure=True)
            if rev.returncode == 0 and rev.stdout.strip():
                return ref
        return candidates[0]
    head_res = run_git(repo_root, ["rev-parse", "HEAD"], allow_failure=True)
    head = head_res.stdout.strip() if head_res.returncode == 0 else ""
    for ref in ("origin/main", "main"):
        mb = run_git(repo_root, ["merge-base", "HEAD", ref], allow_failure=True)
        if mb.returncode == 0 and mb.stdout.strip() and mb.stdout.strip() != head:
            return mb.stdout.strip()
    dirty = run_git(repo_root, ["status", "--porcelain"], allow_failure=True)
    if dirty.returncode == 0 and dirty.stdout.strip():
        return "HEAD"
    prev = run_git(repo_root, ["rev-parse", "--verify", "HEAD~1"], allow_failure=True)
    return "HEAD~1" if prev.returncode == 0 else "HEAD"


def parse_git_diff_added_lines(diff_text: str) -> Dict[str, Set[int]]:
    files: Dict[str, Set[int]] = {}
    current: Optional[str] = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            current = to_posix(raw[6:].strip())
            files.setdefault(current, set())
            continue
        if raw.startswith("+++ /dev/null"):
            current = None
            continue
        m = hunk_re.match(raw)
        if not m or current is None:
            continue
        start = int(m.group(1))
        count = 1 if m.group(2) is None else int(m.group(2))
        if count == 0:
            continue
        line_set = files[current]
        for ln in range(start, start + count):
            line_set.add(ln)
    return files


def collect_changed_files(repo_root: Path, base: str) -> Dict[str, Set[int]]:
    if base == "STAGED":
        args = ["diff", "--cached", "--unified=0", "--diff-filter=ACMR", "--no-color"]
    else:
        args = ["diff", "--unified=0", "--diff-filter=ACMR", "--no-color", base]
    files = parse_git_diff_added_lines(run_git(repo_root, args).stdout)
    if base != "STAGED":
        untracked = run_git(repo_root, ["ls-files", "--others", "--exclude-standard"]).stdout
        for raw in untracked.splitlines():
            rel = to_posix(raw.strip())
            if not rel:
                continue
            abs_path = repo_root / rel
            if not abs_path.is_file():
                continue
            total = len(abs_path.read_text(encoding="utf-8", errors="replace").splitlines())
            files[rel] = set(range(1, max(total, 1) + 1))
    return files


def read_changed_source(repo_root: Path, base: str, rel: str) -> Optional[str]:
    if base == "STAGED":
        show = run_git(repo_root, ["show", f":{to_posix(rel)}"], allow_failure=True)
        return show.stdout if show.returncode == 0 else None
    abs_path = repo_root / rel
    if not abs_path.is_file():
        return None
    return abs_path.read_text(encoding="utf-8", errors="replace")


def _ast_node_key(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant):
        return f"const:{type(node.value).__name__}:{node.value!r}"
    if isinstance(node, ast.Name):
        return f"name:{node.id}"
    if isinstance(node, ast.Attribute):
        base = _ast_node_key(node.value)
        if base and (base.startswith("name:") or base.startswith("attr:")):
            return f"attr:{base.split(':', 1)[1]}.{node.attr}"
    return None


def _is_truthy_constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return False


def _node_line_range(node: ast.AST) -> Tuple[int, int]:
    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", start) or start
    return (start, end)


def _range_overlaps(start: int, end: int, lines: Set[int]) -> bool:
    return any(ln in lines for ln in range(start, end + 1))


def find_pragma_no_cover_violations(file_path: str, source: str, added_lines: Set[int]) -> List[Violation]:
    out: List[Violation] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT and tok.start[0] in added_lines and PRAGMA_NO_COVER_RE.search(tok.string):
                out.append(
                    Violation(
                        file=to_posix(file_path),
                        line=tok.start[0],
                        rule_id="test-quality/no-pragma-no-cover",
                        message="Do not add `# pragma: no cover` on new/modified lines",
                    )
                )
    except tokenize.TokenError:
        pass
    return out


def find_python_modified_branch_lines(source: str, added_lines: Set[int]) -> List[int]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    raw_lines = source.splitlines()
    decision_lines: Set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.If):
            s, e = _node_line_range(node.test)
            decision_lines.update(range(s, e + 1))
            if node.orelse:
                # Locate `else:` or `elif` line between end of body and start of orelse
                body_end = max(getattr(st, "end_lineno", st.lineno) or st.lineno for st in node.body)
                orelse_start = node.orelse[0].lineno
                for ln in range(body_end, orelse_start + 1):
                    if 1 <= ln <= len(raw_lines) and re.match(r"^\s*(?:else\s*:|elif\b)", raw_lines[ln - 1]):
                        decision_lines.add(ln)
        elif isinstance(node, ast.IfExp):
            s, e = _node_line_range(node.test)
            decision_lines.update(range(s, e + 1))
        elif isinstance(node, ast.BoolOp):
            decision_lines.add(node.lineno)
        elif isinstance(node, ast.ExceptHandler):
            decision_lines.add(node.lineno)
        elif hasattr(ast, "Match") and isinstance(node, ast.Match):
            s, e = _node_line_range(node.subject)
            decision_lines.update(range(s, e + 1))
        elif hasattr(ast, "match_case") and isinstance(node, ast.match_case):
            s, e = _node_line_range(node.pattern)
            decision_lines.update(range(s, e + 1))
            if node.guard is not None:
                gs, ge = _node_line_range(node.guard)
                decision_lines.update(range(gs, ge + 1))

    return sorted(ln for ln in decision_lines if ln in added_lines)


_EXACT_SKIP_DECORATORS = {
    "skip",
    "skipIf",
    "skipUnless",
    "unittest.skip",
    "unittest.skipIf",
    "unittest.skipUnless",
    "pytest.mark.skip",
    "pytest.mark.skipif",
}


def _has_skip_decorator(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn_node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        text = ast.unparse(target) if hasattr(ast, "unparse") else ""
        if text in _EXACT_SKIP_DECORATORS:
            return True
    return False


def _body_calls_skip(fn_node: ast.AST) -> bool:
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "skipTest":
            return True
    return False


def _extract_fn_assert_info(fn_node: ast.AST) -> Tuple[bool, Set[str], Set[str]]:
    has_direct = False
    local_calls: Set[str] = set()
    self_calls: Set[str] = set()

    for node in ast.walk(fn_node):
        if isinstance(node, (ast.Assert, ast.Raise)):
            has_direct = True
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                local_calls.add(node.func.id)
                if HELPER_NAME_RE.match(node.func.id):
                    has_direct = True
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                    self_calls.add(attr)
                    if attr.startswith("assert") or attr == "fail" or HELPER_NAME_RE.match(attr):
                        has_direct = True
                elif isinstance(node.func.value, ast.Name) and node.func.value.id == "pytest" and attr == "raises":
                    has_direct = True
                elif HELPER_NAME_RE.match(attr):
                    has_direct = True
                else:
                    local_calls.add(attr)
    return has_direct, local_calls, self_calls


def _propagate_helpers(
    funcs: Dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    use_self: bool,
) -> Set[str]:
    direct: Set[str] = set()
    edges: Dict[str, Set[str]] = {}
    for name, node in funcs.items():
        has_direct, local_calls, self_calls = _extract_fn_assert_info(node)
        if has_direct:
            direct.add(name)
        edges[name] = self_calls | local_calls if use_self else local_calls

    for _ in range(2):
        added = False
        for name, callees in edges.items():
            if name in direct:
                continue
            if any(c in direct for c in callees):
                direct.add(name)
                added = True
        if not added:
            break
    return direct


def analyze_python_test_source(file_path: str, source: str, added_lines: Set[int]) -> List[Violation]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    violations: List[Violation] = []
    posix_path = to_posix(file_path)

    # Top-level module helpers
    mod_funcs: Dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    mod_assert_helpers = _propagate_helpers(mod_funcs, use_self=False)

    # Collect forced exit(0) and tautological asserts overlapping added lines (supports multi-line calls)
    for node in ast.walk(tree):
        s, e = _node_line_range(node)
        ln = s
        if not _range_overlaps(s, e, added_lines):
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            is_zero_exit = (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("sys", "os")
                and node.func.attr in ("exit", "_exit")
                and (
                    (node.func.attr == "exit" and node.func.value.id == "sys" and len(node.args) == 0)
                    or (len(node.args) >= 1 and isinstance(node.args[0], ast.Constant) and node.args[0].value == 0)
                )
            )
            if is_zero_exit:
                violations.append(
                    Violation(posix_path, ln, "test-quality/no-forced-exit-zero", "Do not force exit(0) in tests")
                )
            elif isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                m = node.func.attr
                if m == "assertTrue" and node.args and _is_truthy_constant(node.args[0]):
                    violations.append(
                        Violation(posix_path, ln, "test-quality/no-tautological-assert", "self.assertTrue(<constant truthy>) always passes")
                    )
                elif m == "assertFalse" and node.args and isinstance(node.args[0], ast.Constant) and not node.args[0].value:
                    violations.append(
                        Violation(posix_path, ln, "test-quality/no-tautological-assert", "self.assertFalse(<constant falsy>) always passes")
                    )
                elif m in ("assertEqual", "assertIs") and len(node.args) >= 2:
                    k1, k2 = _ast_node_key(node.args[0]), _ast_node_key(node.args[1])
                    if k1 and k1 == k2:
                        violations.append(
                            Violation(posix_path, ln, "test-quality/no-tautological-assert", f"self.{m}() compares identical operands")
                        )
        elif isinstance(node, ast.Assert):
            if _is_truthy_constant(node.test):
                violations.append(
                    Violation(posix_path, ln, "test-quality/no-tautological-assert", "assert <constant truthy> always passes")
                )
            elif isinstance(node.test, ast.Compare) and len(node.test.ops) == 1 and len(node.test.comparators) == 1:
                if isinstance(node.test.ops[0], (ast.Eq, ast.Is)):
                    k1, k2 = _ast_node_key(node.test.left), _ast_node_key(node.test.comparators[0])
                    if k1 and k1 == k2:
                        violations.append(
                            Violation(posix_path, ln, "test-quality/no-tautological-assert", "assert compares identical operands")
                        )

    def check_test_fn(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, class_assert_methods: Set[str]) -> None:
        if not fn_node.name.startswith("test_"):
            return
        if _has_skip_decorator(fn_node) or _body_calls_skip(fn_node):
            return
        s, e = _node_line_range(fn_node)
        if not _range_overlaps(s, e, added_lines):
            return
        has_direct, local_calls, self_calls = _extract_fn_assert_info(fn_node)
        if has_direct:
            return
        if any(c in mod_assert_helpers for c in local_calls):
            return
        if any(c in class_assert_methods for c in self_calls):
            return
        violations.append(
            Violation(
                posix_path,
                fn_node.lineno,
                "test-quality/no-empty-test",
                f"Test function `{fn_node.name}` contains no assertion, raise, or assertion helper call",
            )
        )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            check_test_fn(node, set())
        elif isinstance(node, ast.ClassDef):
            methods: Dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
                m.name: m for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            class_assert_methods = _propagate_helpers(methods, use_self=True)
            for m in methods.values():
                check_test_fn(m, class_assert_methods)

    violations.sort(key=lambda v: (v.line, v.rule_id))
    return violations


def strip_rust_comments_and_strings(source: str) -> str:
    n = len(source)
    buf = [" "] * n
    i = 0
    block_depth = 0

    while i < n:
        c = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if c == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if c == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                continue
            if c == "\n":
                buf[i] = "\n"
            i += 1
            continue

        if c == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if c == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue

        # Raw strings: r"...", r#"..."#, br#"..."#
        is_raw = (c == "r" and nxt in ('"', "#")) or (
            c == "b" and nxt == "r" and i + 2 < n and source[i + 2] in ('"', "#")
        )
        if is_raw:
            j = i + 2 if c == "b" else i + 1
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                closing = '"' + ("#" * hashes)
                j += 1
                end = source.find(closing, j)
                if end == -1:
                    end = n
                for k in range(j, end):
                    if source[k] == "\n":
                        buf[k] = "\n"
                i = min(n, end + len(closing))
                continue

        if c == '"':
            i += 1
            while i < n and source[i] != '"':
                if source[i] == "\\" and i + 1 < n:
                    if source[i + 1] == "\n":
                        buf[i + 1] = "\n"
                    i += 2
                    continue
                if source[i] == "\n":
                    buf[i] = "\n"
                i += 1
            i += 1
            continue

        # Char literals: 'a', '\'', '\u{10FFFF}', '{', '"' (skip Rust lifetimes like 'a)
        if c == "'":
            if nxt == "\\":
                j = i + 2
                while j < n and source[j] != "'" and source[j] != "\n" and j - i <= 12:
                    j += 1
                if j < n and source[j] == "'":
                    i = j + 1
                    continue
            elif i + 2 < n and source[i + 2] == "'":
                i += 3
                continue

        buf[i] = c
        i += 1

    return "".join(buf)


def find_rust_modified_branch_and_test_lines(source: str, added_lines: Set[int]) -> Tuple[List[int], bool]:
    masked = strip_rust_comments_and_strings(source)
    prod_branch_lines: List[int] = []
    saw_cfg_test = False
    in_test_block = False
    test_brace_depth = 0
    touched_test_block = False

    for idx, line in enumerate(masked.splitlines()):
        ln = idx + 1
        trimmed = line.strip()

        if not in_test_block:
            if re.search(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", trimmed):
                saw_cfg_test = True
            if saw_cfg_test:
                opens = line.count("{")
                closes = line.count("}")
                if opens > 0:
                    in_test_block = True
                    test_brace_depth = opens - closes
                    saw_cfg_test = False
                    if ln in added_lines:
                        touched_test_block = True
                    if test_brace_depth <= 0:
                        in_test_block = False
                        test_brace_depth = 0
                    continue
                if trimmed and not trimmed.startswith("#") and trimmed.endswith(";"):
                    saw_cfg_test = False
                continue
            if ln in added_lines and RUST_BRANCH_RE.search(line):
                prod_branch_lines.append(ln)
            continue

        if ln in added_lines:
            touched_test_block = True
        for ch in line:
            if ch == "{":
                test_brace_depth += 1
            elif ch == "}":
                test_brace_depth -= 1
                if test_brace_depth <= 0:
                    in_test_block = False
                    test_brace_depth = 0
                    break

    return prod_branch_lines, touched_test_block


def audit_static_diff(repo_root: Path, base: str) -> Tuple[List[Violation], Dict[str, object]]:
    changed = collect_changed_files(repo_root, base)
    violations: List[Violation] = []
    touched_py_tests = [p for p in changed if p.startswith(PY_TEST_PREFIX) and p.endswith(".py")]
    touched_rust_tests = any(RUST_TEST_RE.match(p) for p in changed)
    py_branch_changes: List[Tuple[str, List[int]]] = []
    rust_branch_changes: List[Tuple[str, List[int]]] = []

    for rel, added_lines in changed.items():
        if not added_lines:
            continue
        is_py_prod = rel.startswith(PY_PROD_PREFIX) and rel.endswith(".py")
        is_py_test = rel.startswith(PY_TEST_PREFIX) and rel.endswith(".py")
        is_rust_prod = bool(RUST_PROD_RE.match(rel))
        if not (is_py_prod or is_py_test or is_rust_prod):
            continue
        src = read_changed_source(repo_root, base, rel)
        if src is None:
            continue
        if is_py_prod:
            violations.extend(find_pragma_no_cover_violations(rel, src, added_lines))
            b_lines = find_python_modified_branch_lines(src, added_lines)
            if b_lines:
                py_branch_changes.append((rel, b_lines))
        if is_py_test:
            violations.extend(analyze_python_test_source(rel, src, added_lines))
        if is_rust_prod:
            b_lines, hit_test = find_rust_modified_branch_and_test_lines(src, added_lines)
            if hit_test:
                touched_rust_tests = True
            if b_lines:
                rust_branch_changes.append((rel, b_lines))

    if py_branch_changes and not touched_py_tests:
        for rel, b_lines in py_branch_changes:
            violations.append(
                Violation(
                    rel,
                    b_lines[0],
                    "test-quality/branch-change-needs-test",
                    f"Modified Python branch logic on line(s) {', '.join(map(str, b_lines))} without plugin-py/tests/ edits",
                )
            )

    if rust_branch_changes and not touched_rust_tests:
        for rel, b_lines in rust_branch_changes:
            violations.append(
                Violation(
                    rel,
                    b_lines[0],
                    "test-quality/branch-change-needs-test",
                    f"Modified Rust branch logic on line(s) {', '.join(map(str, b_lines))} without Rust test edits",
                )
            )

    summary = {
        "base": base,
        "files": len(changed),
        "py_tests": len(touched_py_tests),
        "rust_tests": touched_rust_tests,
    }
    return violations, summary


def canonicalize_coverage_path(raw_key: str, repo_root: Path) -> str:
    posix = to_posix(raw_key.strip())
    if not posix:
        return ""
    if os.path.isabs(raw_key) or re.match(r"^[A-Za-z]:/", posix):
        try:
            return to_posix(str(Path(raw_key).resolve().relative_to(repo_root.resolve())))
        except ValueError:
            return posix
    if posix.startswith("plugin-py/"):
        return posix
    if posix.startswith("hermes_flux_relay/"):
        return f"plugin-py/{posix}"
    return posix


def has_executable_python_statements(source: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return True
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Name) and stmt.test.id == "TYPE_CHECKING":
            continue
        return True
    return False


def evaluate_incremental_coverage(
    repo_root: Path,
    changed_files: Dict[str, Set[int]],
    coverage_data: Dict[str, object],
    min_line: float = 90.0,
    min_branch: float = 90.0,
) -> Dict[str, object]:
    targets = {
        rel: lines for rel, lines in changed_files.items() if rel.startswith(PY_PROD_PREFIX) and rel.endswith(".py") and lines
    }
    if not targets:
        return {"skipped": True, "ok": True, "issues": [], "line_pct": 100.0, "branch_pct": 100.0}

    raw_files = coverage_data.get("files", {})
    normalized_files: Dict[str, Dict[str, object]] = {}
    if isinstance(raw_files, dict):
        for k, v in raw_files.items():
            norm = canonicalize_coverage_path(k, repo_root)
            if norm and isinstance(v, dict):
                normalized_files[norm] = v

    total_lines = 0
    hit_lines = 0
    total_branches = 0
    hit_branches = 0
    issues: List[str] = []
    uncovered_lines: List[str] = []
    uncovered_branches: List[str] = []

    for rel, added_lines in sorted(targets.items()):
        entry = normalized_files.get(rel)
        if entry is None:
            abs_path = repo_root / rel
            if abs_path.is_file() and has_executable_python_statements(abs_path.read_text(encoding="utf-8", errors="replace")):
                issues.append(f"{rel}: executable Python module is missing from coverage.json (no test imported it)")
            continue

        exec_lines = {int(x) for x in entry.get("executed_lines", [])}  # type: ignore[union-attr]
        miss_lines = {int(x) for x in entry.get("missing_lines", [])}  # type: ignore[union-attr]
        tracked = exec_lines | miss_lines

        for ln in sorted(added_lines):
            if ln not in tracked:
                continue
            total_lines += 1
            if ln in exec_lines:
                hit_lines += 1
            else:
                uncovered_lines.append(f"{rel}:{ln}")

        exec_br = entry.get("executed_branches", [])
        miss_br = entry.get("missing_branches", [])
        if isinstance(exec_br, list):
            for arc in exec_br:
                if isinstance(arc, list) and len(arc) == 2 and int(arc[0]) in added_lines:
                    total_branches += 1
                    hit_branches += 1
        if isinstance(miss_br, list):
            for arc in miss_br:
                if isinstance(arc, list) and len(arc) == 2 and int(arc[0]) in added_lines:
                    total_branches += 1
                    uncovered_branches.append(f"{rel}:{int(arc[0])}->{int(arc[1])}")

    line_pct = 100.0 if total_lines == 0 else (hit_lines / total_lines) * 100.0
    branch_pct = 100.0 if total_branches == 0 else (hit_branches / total_branches) * 100.0

    if line_pct < min_line:
        issues.append(f"Incremental line coverage {line_pct:.1f}% ({hit_lines}/{total_lines}) < {min_line:.1f}%")
    if branch_pct < min_branch:
        issues.append(f"Incremental branch coverage {branch_pct:.1f}% ({hit_branches}/{total_branches}) < {min_branch:.1f}%")

    return {
        "skipped": False,
        "ok": len(issues) == 0,
        "target_count": len(targets),
        "total_lines": total_lines,
        "hit_lines": hit_lines,
        "line_pct": line_pct,
        "total_branches": total_branches,
        "hit_branches": hit_branches,
        "branch_pct": branch_pct,
        "uncovered_lines": uncovered_lines,
        "uncovered_branches": uncovered_branches,
        "issues": issues,
    }


def _run_coverage_to_json(repo_root: Path) -> Dict[str, object]:
    plugin_py = repo_root / "plugin-py"
    with tempfile.TemporaryDirectory(prefix="relay-cov-") as tmpdir:
        cov_file = Path(tmpdir) / ".coverage"
        json_file = Path(tmpdir) / "coverage.json"
        env = os.environ.copy()
        env["COVERAGE_FILE"] = str(cov_file)
        run_res = subprocess.run(
            [sys.executable, "-m", "coverage", "run", "--branch", "--source=hermes_flux_relay", "-m", "unittest", "discover", "-s", "tests"],
            cwd=str(plugin_py),
            env=env,
            check=False,
        )
        if run_res.returncode != 0:
            raise RuntimeError(f"coverage unittest run failed with exit code {run_res.returncode}")
        json_res = subprocess.run(
            [sys.executable, "-m", "coverage", "json", "-o", str(json_file)],
            cwd=str(plugin_py),
            env=env,
            check=False,
        )
        if json_res.returncode != 0:
            raise RuntimeError(f"coverage json export failed with exit code {json_res.returncode}")
        return json.loads(json_file.read_text(encoding="utf-8"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PR test-quality & incremental branch coverage gate")
    parser.add_argument("--mode", choices=("static", "coverage", "all"), default="all")
    parser.add_argument("--base", default=None)
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--min-line", type=float, default=90.0)
    parser.add_argument("--min-branch", type=float, default=90.0)
    parser.add_argument("--coverage-json", default=None)
    parser.add_argument("--repo-root", default=str(DEFAULT_REPO_ROOT))
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    base = resolve_base(repo_root, args.base, args.staged)
    failed = False

    if args.mode in ("static", "all"):
        violations, summary = audit_static_diff(repo_root, base)
        if violations:
            failed = True
            print(f"FAIL check_pr_test_quality static ({len(violations)} violation(s), base={base})", file=sys.stderr)
            for v in violations:
                print(f"  [{v.rule_id}] {v.file}:{v.line} — {v.message}", file=sys.stderr)
        else:
            print(
                f"OK check_pr_test_quality static (base={summary['base']}, files={summary['files']}, "
                f"pyTests={summary['py_tests']}, rustTests={summary['rust_tests']})"
            )

    if args.mode in ("coverage", "all"):
        changed = collect_changed_files(repo_root, base)
        has_py_targets = any(rel.startswith(PY_PROD_PREFIX) and rel.endswith(".py") and lines for rel, lines in changed.items())
        if not has_py_targets:
            print(f"OK check_pr_test_quality coverage skipped (0 changed Python prod files, base={base})")
        else:
            if args.coverage_json:
                cov_path = Path(args.coverage_json)
                if not cov_path.is_file():
                    raise FileNotFoundError(f"coverage json not found: {cov_path}")
                cov_data = json.loads(cov_path.read_text(encoding="utf-8"))
            else:
                cov_data = _run_coverage_to_json(repo_root)
            res = evaluate_incremental_coverage(repo_root, changed, cov_data, min_line=args.min_line, min_branch=args.min_branch)
            if not res["ok"]:
                failed = True
                print(f"FAIL check_pr_test_quality coverage (base={base})", file=sys.stderr)
                for issue in res["issues"]:  # type: ignore[union-attr]
                    print(f"  - {issue}", file=sys.stderr)
                for u in res["uncovered_lines"][:30]:  # type: ignore[index]
                    print(f"  uncovered line: {u}", file=sys.stderr)
                for u in res["uncovered_branches"][:30]:  # type: ignore[index]
                    print(f"  uncovered branch: {u}", file=sys.stderr)
            else:
                print(
                    f"OK check_pr_test_quality coverage (files={res['target_count']}, "
                    f"lines={res['line_pct']:.1f}% [{res['hit_lines']}/{res['total_lines']}], "
                    f"branches={res['branch_pct']:.1f}% [{res['hit_branches']}/{res['total_branches']}])"
                )

    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR check_pr_test_quality: {exc}", file=sys.stderr)
        raise SystemExit(1)
