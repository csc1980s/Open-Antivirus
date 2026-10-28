"""
Unit and Integration Test Suite for Advanced Security & Performance Features:
1. Probabilistic BloomFilter Pre-screening Engine
2. Cryptographic Authenticode Signature Extraction & Trust Analysis
3. IMPHash Threat Intelligence Clustering & C2 Toolchain Detection
4. Gatekeeper Auto-Authorization for Trusted Vendor Binaries
5. Behavioral Process Lineage & Child-Execution Watchdog
"""

import os
import sys
import time
import shutil
import tempfile
from pathlib import Path

from bloom_filter import BloomFilter
from authenticode import verify_pe_authenticode
from imphash_intelligence import lookup_imphash, get_imphash_threat_assessment
from prototype_defense import AllowlistGatekeeper, ProcessLineageWatchdog
import scanner

def test_bloom_filter_prescreening():
    print("[Test 1] Testing BloomFilter Pre-screening...")
    bf = BloomFilter(expected_elements=10000, fp_rate=0.001)
    
    test_hashes = [f"test_hash_{i:04d}_abcdef1234567890" for i in range(1000)]
    bf.add_all(test_hashes)

    # 1. Zero False Negatives: All added items MUST be reported as present
    for h in test_hashes:
        assert bf.contains(h) is True, f"False negative on item: {h}"
    
    # 2. Bounded False Positives:
    absent = [f"absent_{i:04d}_0987654321fedcba" for i in range(1000)]
    fps = sum(1 for h in absent if bf.contains(h))
    print(f"  -> 1,000 present tested (0 false negatives). 1,000 absent tested: {fps} false positives (rate: {fps/1000:.4f})")
    assert fps < 5, f"False positive rate exceeded threshold: {fps}"

    # 3. Persistence
    tmp_path = "test_bloom_tmp.bin"
    try:
        bf.save(tmp_path)
        bf_loaded = BloomFilter.load(tmp_path)
        for h in test_hashes:
            assert bf_loaded.contains(h) is True
        print("  -> BloomFilter save & load verified successfully.")
    finally:
        Path(tmp_path).unlink(missing_ok=True)

def test_authenticode_verification():
    print("\n[Test 2] Testing Cryptographic Authenticode Verification...")
    
    # Test signed executable (python.exe)
    py_res = verify_pe_authenticode(sys.executable)
    print(f"  -> Tested {os.path.basename(sys.executable)}: is_signed={py_res['is_signed']}, signer={py_res.get('signer_name')}, trusted={py_res.get('is_trusted_vendor')}")
    assert py_res["is_signed"] is True, "python.exe must be cryptographically signed"
    assert "Python" in (py_res.get("signer_name") or ""), "Signer must identify Python Software Foundation"

    # Test unsigned file
    unsign_res = verify_pe_authenticode("scanner.py")
    assert unsign_res["is_signed"] is False, "scanner.py must be unsigned"
    assert unsign_res["status"] == "UNSIGNED"
    print("  -> Tested unsigned file (scanner.py): correctly reported as UNSIGNED.")

def test_imphash_threat_intelligence():
    print("\n[Test 3] Testing IMPHash Threat Intelligence Clustering...")
    
    # Test Cobalt Strike Beacon
    cs_hash = "a03c2005a81e9b24e63e265971a81f3a"
    cs_intel = lookup_imphash(cs_hash)
    assert cs_intel is not None, "Cobalt strike beacon IMPHash must be indexed"
    assert cs_intel["family"] == "Cobalt Strike"
    assert cs_intel["severity"] == "CRITICAL"
    print(f"  -> Cobalt Strike match: {cs_intel['family']} ({cs_intel['category']}) - Severity: {cs_intel['severity']}")

    # Test Mimikatz
    mimi_hash = "7a7b8e1a1795ca7ff1d195e3db18e959"
    mimi_intel = lookup_imphash(mimi_hash)
    assert mimi_intel is not None
    assert mimi_intel["family"] == "Mimikatz Sekurlsa"
    print(f"  -> Mimikatz match: {mimi_intel['family']} - Severity: {mimi_intel['severity']}")

    # Test LockBit 3.0 Ransomware
    lb_hash = "2e4c92a95c479e0bf8925484d8525b4b"
    lb_intel = lookup_imphash(lb_hash)
    assert lb_intel is not None
    assert lb_intel["family"] == "LockBit 3.0 (Black)"
    print(f"  -> LockBit ransomware match: {lb_intel['family']} - Severity: {lb_intel['severity']}")

def test_gatekeeper_authenticode_integration():
    print("\n[Test 4] Testing Gatekeeper Trusted Publisher Evaluation...")
    gatekeeper = AllowlistGatekeeper(allowlist_file="test_gk_allowlist.json")
    try:
        # Evaluate python.exe (signed by Python Software Foundation, a trusted vendor)
        verdict = gatekeeper.evaluate_execution_permission(sys.executable)
        print(f"  -> Gatekeeper evaluation on signed binary: verdict={verdict['verdict']}, reason={verdict['reason']}")
        assert verdict["verdict"] == "ALLOW", f"Signed binary must be ALLOWED, got {verdict}"
        assert "Trusted Publisher" in verdict["reason"] or "Python" in verdict.get("signer", "")
    finally:
        Path("test_gk_allowlist.json").unlink(missing_ok=True)

def test_process_lineage_watchdog():
    print("\n[Test 5] Testing Process Lineage Watchdog...")
    watchdog = ProcessLineageWatchdog()
    anomalies = watchdog.audit_active_lineage()
    print(f"  -> Live process lineage audit completed. Active suspicious lineages found: {len(anomalies)}")
    assert isinstance(anomalies, list)
    print("  -> ProcessLineageWatchdog operational.")

def test_scanner_integration():
    print("\n[Test 6] Testing End-to-End Scanner with Bloom & Authenticode...")
    # Inspect python.exe
    pe_info = scanner.inspect_pe_file(sys.executable)
    assert pe_info["is_pe"] is True
    assert pe_info["has_signature"] is True
    assert "auth_info" in pe_info
    assert pe_info["auth_info"]["is_signed"] is True
    print(f"  -> Deep PE inspection: {pe_info['machine']}, Authenticode Signer: {pe_info['auth_info']['signer_name']}, Verdict: {pe_info['verdict']}")

if __name__ == "__main__":
    print("=" * 70)
    print("RUNNING ADVANCED DEFENSIVE & SCANNING SUITE TESTS")
    print("=" * 70)
    test_bloom_filter_prescreening()
    test_authenticode_verification()
    test_imphash_threat_intelligence()
    test_gatekeeper_authenticode_integration()
    test_process_lineage_watchdog()
    test_scanner_integration()
    print("=" * 70)
    print("ALL 6 TESTS PASSED SUCCESSFULLY [OK]")
    print("=" * 70)
