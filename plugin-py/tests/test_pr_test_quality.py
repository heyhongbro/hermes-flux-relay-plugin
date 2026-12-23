from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "check_pr_test_quality.py"


def _load_gate_module():
    spec = importlib.util.spec_from_file_location("check_pr_test_quality", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


gate = _load_gate_module()


def _init_git_repo(root: Path) -> None:
    def run(*args: str) -> None:
        subprocess.run(["git", *args], cwd=str(root), check=True, capture_output=True, text=True)

    run("init", "-b", "main")
    run("config", "user.email", "test@example.com")
    run("config", "user.name", "Test User")
    (root / "README.md").write_text("# fixture\n", encoding="utf-8")
    run("add", "README.md")
    run("commit", "-m", "init")


class PrTestQualityGateTests(unittest.TestCase):
    def test_parse_diff_and_pragma_only_added_lines(self) -> None:
        diff = "\n".join(
            [
                "+++ b/plugin-py/hermes_flux_relay/sample.py",
                "@@ -10,0 +11,2 @@",
                "+if flag:",
                "+    pass",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                "-removed",
            ]
        )
        parsed = gate.parse_git_diff_added_lines(diff)
        self.assertEqual(parsed, {"plugin-py/hermes_flux_relay/sample.py": {11, 12}})

        src = (
            "try:\n"
            "    import optional_mod\n"
            "except ImportError:  # pragma: no cover - legacy line\n"
            "    optional_mod = None\n"
            "x = 1  # pragma: no cover\n"
        )
        # Pre-existing pragma on untouched line 3 must NOT fail
        self.assertEqual(gate.find_pragma_no_cover_violations("plugin-py/hermes_flux_relay/a.py", src, {1, 2}), [])
        # Newly added pragma on line 5 MUST fail
        hits = gate.find_pragma_no_cover_violations("plugin-py/hermes_flux_relay/a.py", src, {5})
        self.assertEqual([(v.rule_id, v.line) for v in hits], [("test-quality/no-pragma-no-cover", 5)])

    def test_python_modified_branch_lines_header_only(self) -> None:
        src = (
            "def f(a, b):\n"
            "    if a > 0:\n"
            "        y = 1\n"
            "    else:\n"
            "        y = a if b else 2\n"
            "    try:\n"
            "        return y\n"
            "    except ValueError:\n"
            "        return 0\n"
        )
        self.assertEqual(gate.find_python_modified_branch_lines(src, {3, 7}), [])
        self.assertEqual(gate.find_python_modified_branch_lines(src, {2, 4, 5, 8}), [2, 4, 5, 8])

    def test_python_test_scanner_covers_helpers_tautology_exit_and_skip(self) -> None:
        src = (
            "import sys\n"
            "import unittest\n"
            "class DemoTests(unittest.TestCase):\n"
            "    def _assert_env(self, val):\n"
            "        self.assertEqual(val, 42)\n"
            "    def _wrap_env(self, val):\n"
            "        self._assert_env(val)\n"
            "    def test_bad(self):\n"
            "        sys.exit(0)\n"
            "        self.assertTrue(True)\n"
            "        self.assertFalse(False)\n"
            "        self.assertEqual(x, x)\n"
            "        assert True\n"
            "        assert a == a\n"
            "    def test_empty(self):\n"
            "        x = 1\n"
            "    def test_helper_2hop_ok(self):\n"
            "        self._wrap_env(actual)\n"
            "    def test_skip_inner(self):\n"
            "        self.skipTest('not applicable')\n"
            "    @unittest.skip('reason')\n"
            "    def test_skip_dec(self):\n"
            "        pass\n"
            "    @allow_skip_warning\n"
            "    def test_custom_dec_not_skipped(self):\n"
            "        y = 2\n"
            "    def test_multiline_tautology(self):\n"
            "        self.assertEqual(\n"
            "            actual,\n"
            "            actual,\n"
            "        )\n"
            "    def test_real_ok(self):\n"
            "        self.assertEqual(actual, expected)\n"
        )
        added = {9, 10, 11, 12, 13, 14, 16, 18, 20, 23, 26, 29, 30, 33}
        violations = gate.analyze_python_test_source("plugin-py/tests/test_demo.py", src, added)
        self.assertEqual(
            [(v.rule_id, v.line) for v in violations],
            [
                ("test-quality/no-forced-exit-zero", 9),
                ("test-quality/no-tautological-assert", 10),
                ("test-quality/no-tautological-assert", 11),
                ("test-quality/no-tautological-assert", 12),
                ("test-quality/no-tautological-assert", 13),
                ("test-quality/no-tautological-assert", 14),
                ("test-quality/no-empty-test", 15),
                ("test-quality/no-empty-test", 25),
                ("test-quality/no-tautological-assert", 28),
            ],
        )

    def test_rust_scanner_masks_raw_strings_and_tracks_cfg_test(self) -> None:
        src = (
            "fn prod(x: usize) -> usize {\n"
            '    let s = r#"if true { match x { _ => 1 } }"#;\n'
            "    let ch = '{';\n"
            "    /* nested /* c */ if x > 0 */\n"
            "    if x > 0 { x } else { 0 }\n"
            "}\n"
            "#[cfg(test)]\n"
            "#[allow(dead_code)]\n"
            "mod tests {\n"
            "    fn t() {\n"
            "        if true { assert_eq!(1, 1); }\n"
            "    }\n"
            "}\n"
        )
        masked = gate.strip_rust_comments_and_strings(src)
        self.assertNotIn("match x", masked)
        self.assertNotIn("nested", masked)
        self.assertEqual(gate.find_rust_modified_branch_and_test_lines(src, {2, 3, 4}), ([], False))
        self.assertEqual(gate.find_rust_modified_branch_and_test_lines(src, {5, 11}), ([5], True))

    def test_coverage_path_normalization_and_negative_exit_arcs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod_file = root / "plugin-py" / "hermes_flux_relay" / "sample.py"
            mod_file.parent.mkdir(parents=True, exist_ok=True)
            mod_file.write_text("def f(x):\n    if x:\n        return 1\n    return 0\n", encoding="utf-8")

            types_file = root / "plugin-py" / "hermes_flux_relay" / "doc_only.py"
            types_file.write_text('"""doc only module"""\n', encoding="utf-8")

            untested = root / "plugin-py" / "hermes_flux_relay" / "untested.py"
            untested.write_text("def boom():\n    return 1\n", encoding="utf-8")

            # Windows backslash relative path key must match repo-relative POSIX path
            self.assertEqual(
                gate.canonicalize_coverage_path(r"hermes_flux_relay\sample.py", root),
                "plugin-py/hermes_flux_relay/sample.py",
            )
            self.assertEqual(
                gate.canonicalize_coverage_path(str(mod_file), root),
                "plugin-py/hermes_flux_relay/sample.py",
            )

            changed = {
                "plugin-py/hermes_flux_relay/sample.py": {1, 2, 3, 4},
                "plugin-py/hermes_flux_relay/doc_only.py": {1},
            }
            cov_fail = {
                "files": {
                    r"hermes_flux_relay\sample.py": {
                        "executed_lines": [1, 2, 3],
                        "missing_lines": [4],
                        "executed_branches": [[2, 3]],
                        "missing_branches": [[2, -1]],
                    }
                }
            }
            res_fail = gate.evaluate_incremental_coverage(root, changed, cov_fail, 90.0, 90.0)
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["hit_branches"], 1)
            self.assertEqual(res_fail["total_branches"], 2)
            self.assertEqual(res_fail["uncovered_branches"], ["plugin-py/hermes_flux_relay/sample.py:2->-1"])

            cov_pass = {
                "files": {
                    "hermes_flux_relay/sample.py": {
                        "executed_lines": [1, 2, 3, 4],
                        "missing_lines": [],
                        "executed_branches": [[2, 3], [2, -1]],
                        "missing_branches": [],
                    }
                }
            }
            res_pass = gate.evaluate_incremental_coverage(root, changed, cov_pass, 90.0, 90.0)
            self.assertTrue(res_pass["ok"])
            self.assertEqual(res_pass["line_pct"], 100.0)
            self.assertEqual(res_pass["branch_pct"], 100.0)

            with_untested = dict(changed)
            with_untested["plugin-py/hermes_flux_relay/untested.py"] = {1, 2}
            res_untested = gate.evaluate_incremental_coverage(root, with_untested, cov_pass, 90.0, 90.0)
            self.assertFalse(res_untested["ok"])
            self.assertTrue(any("untested.py" in i for i in res_untested["issues"]))

    def test_cli_staged_and_coverage_json_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            # Clean repo passes both modes
            self.assertEqual(gate.main(["--mode", "all", "--repo-root", str(root), "--base", "HEAD"]), 0)

            # Stage a Python prod branch without test -> static FAIL
            py_mod = root / "plugin-py" / "hermes_flux_relay" / "feat.py"
            py_mod.parent.mkdir(parents=True, exist_ok=True)
            py_mod.write_text("def check(x):\n    if x:\n        return 1\n    return 0\n", encoding="utf-8")
            subprocess.run(["git", "add", "plugin-py/hermes_flux_relay/feat.py"], cwd=str(root), check=True)
            self.assertEqual(gate.main(["--mode", "static", "--repo-root", str(root), "--staged"]), 1)

            # Add matching test -> static PASS
            py_test = root / "plugin-py" / "tests" / "test_feat.py"
            py_test.parent.mkdir(parents=True, exist_ok=True)
            py_test.write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(actual, 1)\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "plugin-py/tests/test_feat.py"], cwd=str(root), check=True)
            self.assertEqual(gate.main(["--mode", "static", "--repo-root", str(root), "--staged"]), 0)

            # Coverage JSON check via CLI
            cov_json = root / "cov.json"
            cov_json.write_text(
                json.dumps(
                    {
                        "files": {
                            "hermes_flux_relay/feat.py": {
                                "executed_lines": [1, 2, 3, 4],
                                "missing_lines": [],
                                "executed_branches": [[2, 3], [2, 4]],
                                "missing_branches": [],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                gate.main(["--mode", "coverage", "--repo-root", str(root), "--staged", "--coverage-json", str(cov_json)]),
                0,
            )

            # Failing coverage JSON path via CLI returns 1
            cov_fail_json = root / "cov_fail.json"
            cov_fail_json.write_text(
                json.dumps(
                    {
                        "files": {
                            "hermes_flux_relay/feat.py": {
                                "executed_lines": [1, 2],
                                "missing_lines": [3, 4],
                                "executed_branches": [[2, 3]],
                                "missing_branches": [[2, 4]],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                gate.main(["--mode", "coverage", "--repo-root", str(root), "--staged", "--coverage-json", str(cov_fail_json)]),
                1,
            )

            # GITHUB_BASE_REF resolves merge-base so advancing base branch does NOT false-fail
            subprocess.run(["git", "commit", "-m", "feat change"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "checkout", "-b", "feat-doc"], cwd=str(root), check=True, capture_output=True)
            (root / "DOC.md").write_text("doc only\n", encoding="utf-8")
            subprocess.run(["git", "add", "DOC.md"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-m", "doc"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "checkout", "main"], cwd=str(root), check=True, capture_output=True)
            (root / "plugin-py" / "hermes_flux_relay" / "other.py").write_text("def g(a):\n    if a:\n        return 1\n    return 0\n", encoding="utf-8")
            subprocess.run(["git", "add", "plugin-py/hermes_flux_relay/other.py"], cwd=str(root), check=True)
            subprocess.run(["git", "commit", "-m", "main advances"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "checkout", "feat-doc"], cwd=str(root), check=True, capture_output=True)
            old_env = os.environ.get("GITHUB_BASE_REF")
            try:
                os.environ["GITHUB_BASE_REF"] = "main"
                self.assertEqual(gate.main(["--mode", "static", "--repo-root", str(root)]), 0)
            finally:
                if old_env is None:
                    os.environ.pop("GITHUB_BASE_REF", None)
                else:
                    os.environ["GITHUB_BASE_REF"] = old_env

            # Missing --coverage-json errors cleanly when a Python prod file changed
            with self.assertRaises(FileNotFoundError):
                gate.main(["--mode", "coverage", "--repo-root", str(root), "--base", "HEAD~2", "--coverage-json", str(root / "nope.json")])


if __name__ == "__main__":
    unittest.main()
