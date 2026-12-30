#!/usr/bin/env python3
"""Checked-in mandatory Stage 1C host-dependency test runner (PY-1C-41 + PY-1C-27a).

Invoked by both `hermes-container-e2e` and `windows-hermes-e2e` CI jobs under the
active Hermes Python environment with `HERMES_REQUIRE_HOST_TESTS=1`. Fails closed
if either required test is missing, skipped, fails, or errors.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

MANDATORY_HOST_TESTS = (
    "tests.test_dashboard_api.Stage1CDashboardSecurityTests."
    "test_py_1c_41_mandatory_host_fastapi_asgi_both_bridges",
    "tests.test_plugin_isolation_compat.Stage1CPluginIsolationTests."
    "test_py_1c_27a_real_pyyaml_pre_collapse_safe_loader",
)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    plugin_py = repo_root / "plugin-py"
    if str(plugin_py) not in sys.path:
        sys.path.insert(0, str(plugin_py))

    if os.environ.get("HERMES_REQUIRE_HOST_TESTS") != "1":
        sys.stderr.write(
            "ERROR: HERMES_REQUIRE_HOST_TESTS=1 is required for run_stage1c_host_tests.py\n"
        )
        return 2

    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for test_name in MANDATORY_HOST_TESTS:
        loaded = loader.loadTestsFromName(test_name)
        if loaded.countTestCases() != 1:
            sys.stderr.write(
                f"ERROR: expected 1 test for {test_name}, loaded {loaded.countTestCases()}\n"
            )
            return 2
        suite.addTest(loaded)

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    expected = len(MANDATORY_HOST_TESTS)
    if (
        not result.wasSuccessful()
        or result.testsRun != expected
        or result.skipped
        or result.failures
        or result.errors
    ):
        sys.stderr.write(
            "ERROR: mandatory Stage 1C host tests did not cleanly pass "
            f"(testsRun={result.testsRun}/{expected}, skipped={len(result.skipped)}, "
            f"failures={len(result.failures)}, errors={len(result.errors)})\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
