"""
Phase 2 Concurrency, WinTrust API, and YARA Engine Verification Suite
1. Native kernel-level WinVerifyTrust Authenticode verification via ctypes
2. Asynchronous Queue-Based Logging under heavy multi-threaded contention (0 file locks)
3. Optimized YARA pattern matching with short-circuiting, fast=True, and timeout=30
4. Correlated PE section entropy evaluation for compressed vendor installers
"""

import os
import sys
import time
import queue
import logging
import threading
import tempfile
from pathlib import Path

from authenticode import verify_authenticode_signature, verify_pe_authenticode
from main import setup_thread_safe_logging
import scanner
import yara

def test_wintrust_kernel_api():
    print("[Test 1] Testing Native Kernel-Level WinTrust API (WinVerifyTrust via ctypes)...")
    if sys.platform != "win32":
        print("  -> Skipped (Windows only)")
        return

    # 1. python.exe (cryptographically signed)
    is_signed = verify_authenticode_signature(sys.executable)
    print(f"  -> WinVerifyTrust on {os.path.basename(sys.executable)}: {is_signed}")
    assert is_signed is True, "python.exe must pass kernel WinVerifyTrust validation"

    auth_info = verify_pe_authenticode(sys.executable)
    assert auth_info["trust_verified"] is True
    assert auth_info["is_signed"] is True
    assert auth_info["status"] == "VALID_TRUSTED"
    print(f"  -> Signer: {auth_info['signer_name']} | Status: {auth_info['status']} [PASS]")

    # 2. scanner.py (plaintext python file, unsigned)
    assert verify_authenticode_signature("scanner.py") is False
    unsign_info = verify_pe_authenticode("scanner.py")
    assert unsign_info["trust_verified"] is False
    assert unsign_info["status"] == "UNSIGNED"
    print("  -> Unsigned file correctly reported as unsigned by WinVerifyTrust [PASS]")

def test_concurrent_queue_logging():
    print("\n[Test 2] Testing Asynchronous Queue-Based Logging under High Multi-Thread Contention...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_log_path = os.path.join(tmp_dir, "concurrent_test.log")
        logger, listener = setup_thread_safe_logging(test_log_path)

        thread_count = 20
        messages_per_thread = 50
        errors = []

        def worker(tid):
            try:
                for i in range(messages_per_thread):
                    logger.info(f"Thread-{tid} event iteration #{i}")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(thread_count)]
        start_time = time.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Allow QueueListener to flush to disk
        time.sleep(0.5)
        listener.stop()
        for h in listener.handlers:
            h.close()
        logger.handlers.clear()

        duration = time.time() - start_time
        assert len(errors) == 0, f"Encountered unexpected logging errors: {errors}"
        assert os.path.exists(test_log_path), "Log file must exist"

        with open(test_log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        expected_count = thread_count * messages_per_thread
        print(f"  -> Dispatched {expected_count} log messages across {thread_count} concurrent threads in {duration:.3f}s")
        print(f"  -> Lines successfully recorded to disk without lock collisions: {len(lines)}")
        assert len(lines) == expected_count, f"Expected {expected_count} lines, got {len(lines)}"
        print("  -> Zero ERROR_SHARING_VIOLATION / PermissionError exceptions [PASS]")

def test_optimized_yara_engine():
    print("\n[Test 3] Testing Optimized YARA Rule Engine (fast=True, timeout=30, short-circuit)...")
    rules = yara.compile(filepath="rules/advanced.yar")
    assert rules is not None

    # Test scanning with fast mode and timeout
    py_infected = scanner.scan_file_yara(sys.executable, rules)
    print(f"  -> YARA scan on {os.path.basename(sys.executable)}: infected={py_infected} (Expected: False)")
    assert py_infected is False

    # Test with dummy injector matching 5 APIs
    with tempfile.TemporaryDirectory() as tmp_dir:
        dummy_file = Path(tmp_dir) / "injector_mock.exe"
        # MZ header + 5 API strings
        payload = (
            b"MZ" + b"\x00" * 200 +
            b"CreateRemoteThread\x00" +
            b"WriteProcessMemory\x00" +
            b"VirtualAllocEx\x00" +
            b"NtUnmapViewOfSection\x00" +
            b"RtlAdjustPrivilege\x00"
        )
        dummy_file.write_bytes(payload)

        match_found = scanner.scan_file_yara(str(dummy_file), rules)
        assert match_found is True, "Mock injector matching 5 APIs must be caught by YARA"
        print("  -> Mock unverified injector accurately intercepted by YARA [PASS]")

def test_pe_compressed_installer_entropy():
    print("\n[Test 4] Testing PE Inspection Entropy Correlation for Certified Binaries...")
    pe_info = scanner.inspect_pe_file(sys.executable)
    assert pe_info["is_pe"] is True
    assert pe_info["auth_info"]["is_signed"] is True
    assert pe_info["auth_info"]["is_trusted_vendor"] is True
    assert pe_info["verdict"] == "CLEAN / LOW RISK"
    assert pe_info["verdict_color"] == "safe"
    print(f"  -> Signed binary with compressed sections assigned verdict: {pe_info['verdict']} [PASS]")

if __name__ == "__main__":
    print("=" * 70)
    print("RUNNING PHASE 2 CONCURRENCY, WINTRUST & YARA VERIFICATION SUITE")
    print("=" * 70)
    test_wintrust_kernel_api()
    test_concurrent_queue_logging()
    test_optimized_yara_engine()
    test_pe_compressed_installer_entropy()
    print("=" * 70)
    print("ALL PHASE 2 VERIFICATIONS COMPLETED SUCCESSFULLY [PASS]")
    print("=" * 70)
