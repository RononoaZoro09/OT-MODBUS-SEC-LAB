"""Run the OT lab security tests and print a plain-English summary.

Usage:
    python run_tests.py

Exits 0 if all tests pass, 1 if any fail.
"""

import re
import subprocess
import sys
from pathlib import Path

TEST_FILES = ["tests/test_ot_security.py", "tests/test_ot_pentest.py"]


def main():
    all_passed = True

    for test_file in TEST_FILES:
        path = Path(test_file)
        if not path.exists():
            print("=" * 60)
            print(f"MISSING: {test_file} not found")
            print("=" * 60)
            all_passed = False
            continue

        print("=" * 60)
        print(f"Running {test_file}")
        print("=" * 60)

        result = subprocess.run(
            [sys.executable, "-m", "unittest", test_file, "-v"],
            capture_output=True,
            text=True,
        )

        # Count tests from the "Ran N tests" line
        ran_match = re.search(r"Ran (\d+) test", result.stdout)
        if ran_match:
            print(f"  {ran_match.group(0)}")

        # Show OK or FAILED
        summary = "OK" if result.returncode == 0 else "FAILED"
        if summary == "FAILED":
            all_passed = False
        print(f"  {summary}")

        # Show failure tracebacks if any
        if result.returncode != 0:
            combined = result.stdout + result.stderr
            in_traceback = False
            for line in combined.splitlines():
                if "Traceback" in line:
                    in_traceback = True
                if in_traceback and line.strip():
                    print(f"  {line.strip()[:120]}")
                if in_traceback and line.strip() and not line.startswith(" "):
                    in_traceback = False

    print("=" * 60)
    if all_passed:
        print("RESULT: ALL TESTS PASSED")
        print("Every security control holds — every attack attempt was blocked.")
        return 0
    else:
        print("RESULT: SOME TESTS FAILED")
        print("The lab's security model is broken. Fix before use.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
