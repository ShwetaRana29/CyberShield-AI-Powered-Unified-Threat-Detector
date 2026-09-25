#!/usr/bin/env python3
"""
CyberShield Test Runner
Discovers and executes all unit and integration tests.
"""
import sys
import unittest
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add backend directory to sys.path
BASE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = BASE_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

def run_tests():
    print("=" * 60)
    print("[TEST] Running CyberShield Test Suite")
    print("=" * 60)
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(BACKEND_DIR / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        sys.exit(1)
    print("\n[SUCCESS] All CyberShield tests passed successfully!\n")

if __name__ == "__main__":
    run_tests()
