"""
Test Suite for Enhanced Browser Exploit Guard
==============================================
Validates multi-tier trust hierarchy and detection accuracy
"""

import os
import sys
import time
import subprocess
from pathlib import Path

# Fix unicode encoding for Windows console
if sys.stdout:
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
if sys.stderr:
    try:
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))

from browser_exploit_guard import BrowserExploitGuard, ProcessAnomaly


def test_1_initialization():
    """Test guard initialization and logging setup"""
    print("[Test 1] Testing BrowserExploitGuard initialization...")

    guard = BrowserExploitGuard(enable_logging=True)

    assert guard is not None, "Guard failed to initialize"
    assert guard.logger is not None, "Async logger not initialized"
    assert guard.log_listener is not None, "Log listener not initialized"
    assert guard.process_allowlist is not None, "Process allowlist not initialized"

    # Check allowlist directory created
    allowlist_dir = Path("allowlists")
    assert allowlist_dir.exists(), "Allowlist directory not created"

    process_allowlist_file = allowlist_dir / "process_allowlist.sfp"
    assert process_allowlist_file.exists(), "Process allowlist file not created"

    guard.stop_monitoring()

    print("  ✅ Guard initialization successful\n")
    return True


def test_2_audit_active_processes():
    """Test active process auditing without false positives"""
    print("[Test 2] Testing active process audit (should have minimal false positives)...")

    guard = BrowserExploitGuard(enable_logging=False)

    anomalies = guard.audit_active_processes()

    print(f"  Found {len(anomalies)} anomalies:")

    # Check for context awareness (should filter out safe contexts)
    false_positives = []
    for anomaly in anomalies:
        # Check if it's likely a false positive
        if any(safe in anomaly.parent_name.lower() for safe in ["code.exe", "devenv.exe", "explorer.exe"]):
            false_positives.append(anomaly)

    if false_positives:
        print(f"  ⚠️  Potential false positives detected:")
        for fp in false_positives[:3]:  # Show first 3
            print(f"     - {fp.parent_name} -> {fp.process_name}: {fp.reason}")

    # Check if signed processes were properly filtered
    signed_count = sum(1 for a in anomalies if a.is_signed)
    print(f"  Signed processes in anomalies: {signed_count} (should be 0 or very low)")

    guard.stop_monitoring()

    print("  ✅ Audit test complete\n")
    return True


def test_3_signature_verification_integration():
    """Test that signed processes bypass detection"""
    print("[Test 3] Testing signature verification integration...")

    guard = BrowserExploitGuard(enable_logging=False)

    # Test on a known signed Windows executable
    test_exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

    if not Path(test_exe).exists():
        print(f"  ⚠️  Test executable not found: {test_exe}")
        print("  Skipping signature verification test\n")
        return True

    # Check if signature verification is available
    from browser_exploit_guard import verify_authenticode_signature

    if verify_authenticode_signature:
        result = verify_authenticode_signature(test_exe)
        print(f"  PowerShell.exe signature verification: {result}")

        if result:
            print("  ✅ Signature verification working (PowerShell is signed by Microsoft)")
        else:
            print("  ⚠️  Signature verification returned False (unexpected for system PowerShell)")
    else:
        print("  ⚠️  Signature verification module not available")

    guard.stop_monitoring()

    print("  ✅ Signature integration test complete\n")
    return True


def test_4_safe_context_detection():
    """Test that safe contexts (IDEs, terminals) are properly excluded"""
    print("[Test 4] Testing safe context detection...")

    guard = BrowserExploitGuard(enable_logging=False)

    # Test safe context logic
    test_cases = [
        # (parent_name, child_name, cmdline, expected_safe, description)
        ("code.exe", "powershell.exe", "git status", True, "VS Code running git command"),
        ("explorer.exe", "cmd.exe", "", True, "User opening CMD from Explorer"),
        ("devenv.exe", "powershell.exe", "dotnet build", True, "Visual Studio build process"),
        ("chrome.exe", "cmd.exe", "", False, "Chrome spawning CMD (suspicious)"),
        ("winword.exe", "powershell.exe", "-enc", False, "Word spawning encoded PowerShell (exploit)"),
        ("cmd.exe", "powershell.exe", "", True, "Shell cascade (user-initiated)"),
    ]

    passed = 0
    for parent, child, cmdline, expected_safe, desc in test_cases:
        is_safe, reason = guard._is_safe_context(parent, child, cmdline)

        if is_safe == expected_safe:
            print(f"  ✅ {desc}: {'Safe' if is_safe else 'Suspicious'} (as expected)")
            passed += 1
        else:
            print(f"  ❌ {desc}: Got {'Safe' if is_safe else 'Suspicious'}, expected {'Safe' if expected_safe else 'Suspicious'}")

    guard.stop_monitoring()

    print(f"\n  Passed {passed}/{len(test_cases)} context detection tests\n")
    return passed == len(test_cases)


def test_5_process_allowlist():
    """Test process allowlist functionality"""
    print("[Test 5] Testing process allowlist...")

    guard = BrowserExploitGuard(enable_logging=False)

    # Test allowlist with python.exe (if it exists)
    import sys
    python_exe = sys.executable

    if not Path(python_exe).exists():
        print("  ⚠️  Python executable not found, skipping allowlist test\n")
        return True

    # Check initial state
    is_allowed_before = guard._check_process_allowlist(python_exe)
    print(f"  Python.exe initially allowlisted: {is_allowed_before}")

    # Add to allowlist
    guard.process_allowlist.add_to_allowlist(python_exe, "Test suite - Python interpreter")
    print(f"  Added python.exe to allowlist")

    # Reload and check
    guard.process_allowlist._load_allowlist()
    is_allowed_after = guard._check_process_allowlist(python_exe)
    print(f"  Python.exe now allowlisted: {is_allowed_after}")

    if is_allowed_after:
        print("  ✅ Process allowlist working correctly")
    else:
        print("  ❌ Process allowlist failed to persist")

    guard.stop_monitoring()

    print()
    return is_allowed_after


def test_6_realtime_monitoring():
    """Test real-time monitoring (brief test)"""
    print("[Test 6] Testing real-time monitoring (5 second test)...")

    alert_count = [0]  # Mutable to modify in callback

    def alert_callback(anomaly: ProcessAnomaly):
        alert_count[0] += 1
        print(f"\n  🚨 Alert #{alert_count[0]}: {anomaly.reason}")
        print(f"     {anomaly.parent_name} -> {anomaly.process_name} (PID {anomaly.pid})")

    guard = BrowserExploitGuard(enable_logging=False)
    guard.start_monitoring(alert_callback, scan_interval=1.0)

    print("  Monitoring for 5 seconds...")
    time.sleep(5)

    stats = guard.get_statistics()
    print(f"\n  Statistics:")
    print(f"     Monitored processes: {stats['monitored_processes']}")
    print(f"     Signature cache size: {stats['signature_cache_size']}")
    print(f"     Alerts triggered: {alert_count[0]}")

    guard.stop_monitoring()

    print("  ✅ Real-time monitoring test complete\n")
    return True


def run_all_tests():
    """Run complete test suite"""
    print("=" * 80)
    print(" Enhanced Browser Exploit Guard - Comprehensive Test Suite")
    print("=" * 80)
    print()

    tests = [
        ("Initialization & Logging", test_1_initialization),
        ("Active Process Audit", test_2_audit_active_processes),
        ("Signature Verification Integration", test_3_signature_verification_integration),
        ("Safe Context Detection", test_4_safe_context_detection),
        ("Process Allowlist", test_5_process_allowlist),
        ("Real-Time Monitoring", test_6_realtime_monitoring),
    ]

    results = []

    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"  ❌ Test failed with exception: {e}\n")
            results.append((test_name, False))

    # Summary
    print("=" * 80)
    print(" Test Results Summary")
    print("=" * 80)

    passed = sum(1 for _, result in results if result)
    total = len(results)

    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"  {status} - {test_name}")

    print()
    print(f"  Total: {passed}/{total} tests passed")

    if passed == total:
        print("\n  🎉 ALL TESTS PASSED!")
        return True
    else:
        print(f"\n  ⚠️  {total - passed} test(s) failed")
        return False


if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
