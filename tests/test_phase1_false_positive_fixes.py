"""
Unit & Integration Verification for Phase 1 False Positive Fixes:
1. ClamAV-Style Hash Allowlist Engine (.fp and .sfp parsing & appending)
2. Native CryptAPI Authenticode Verification in scan_file()
3. Allowlist Overriding of Threat Signatures and Heuristics
4. Quarantine Vault Mark as False Positive workflow
"""

import os
import sys
import shutil
import hashlib
import tempfile
from pathlib import Path

from hash_allowlist import HashAllowlist, _hash_allowlist
from authenticode import verify_pe_authenticode
import scanner
from prototype_defense import QuarantineVault, AllowlistGatekeeper

def test_hash_allowlist_engine():
    print("[Test 1] Testing HashAllowlist Engine (.fp & .sfp parsing)...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        al = HashAllowlist(allowlist_dir=tmp_dir)
        
        # Test default files created
        fp_path = Path(tmp_dir) / "user_false_positives.fp"
        sfp_path = Path(tmp_dir) / "user_false_positives.sfp"
        assert fp_path.exists(), ".fp default file must exist"
        assert sfp_path.exists(), ".sfp default file must exist"

        test_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        test_md5 = "0123456789abcdef0123456789abcdef"

        assert not al.is_allowed(test_sha256)
        assert not al.is_allowed(test_md5)

        # Add entries
        al.add_to_allowlist(test_sha256, hash_type="sha256", note="Safe Test Application")
        al.add_to_allowlist(test_md5, hash_type="md5", note="Safe Test Library")

        assert al.is_allowed(test_sha256) is True
        assert al.is_allowed(test_md5) is True

        # Test reload from disk
        al_reloaded = HashAllowlist(allowlist_dir=tmp_dir)
        assert al_reloaded.is_allowed(test_sha256) is True
        assert al_reloaded.is_allowed(test_md5) is True

        counts = al_reloaded.get_counts()
        assert counts["sha256"] == 1
        assert counts["md5"] == 1
        assert counts["total"] == 2
        print("  -> HashAllowlist persistence and parsing verified successfully [PASS].")

def test_scanner_allowlist_precedence():
    print("\n[Test 2] Testing Scanner Allowlist Precedence over Threat Signatures...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_file = Path(tmp_dir) / "legitimate_app.exe"
        test_file.write_bytes(b"MZ" + b"\x00" * 512 + b"BENIGN_CUSTOM_TOOL")
        
        file_hash = scanner.get_file_hash(str(test_file))
        
        # Simulate that this hash is marked in the malware signature database (e.g., false alarm)
        signatures = {file_hash: "Win32.FalseAlarm.Simulated"}

        # Without allowlist, scanner flags it as infected
        verdict_infected = scanner.scan_file(str(test_file), signatures, yara_rules=None)
        assert verdict_infected is True, "Must be flagged prior to allowlisting"
        print("  -> File flagged as infected via signature match prior to allowlist [PASS].")

        # Now add hash to user allowlist
        _hash_allowlist.add_to_allowlist(file_hash, hash_type="sha256", note="User Whitelisted App")

        # With allowlist, scanner should immediately declare it clean
        verdict_clean = scanner.scan_file(str(test_file), signatures, yara_rules=None)
        assert verdict_clean is False, "Allowlisted file must be reported as CLEAN (False)"
        print("  -> File immediately reported CLEAN after allowlist registration [PASS].")

        # Clean up test hash from allowlist
        with _hash_allowlist._lock:
            _hash_allowlist.sha256_allowlist.discard(file_hash)

def test_authenticode_scanner_bypass():
    print("\n[Test 3] Testing Native Authenticode Bypass for Certified Binaries...")
    # sys.executable is python.exe, cryptographically signed by Python Software Foundation
    auth_info = verify_pe_authenticode(sys.executable)
    print(f"  -> Binary: {os.path.basename(sys.executable)}, Signer: {auth_info.get('signer_name')}, Trusted: {auth_info.get('is_trusted_vendor')}")
    assert auth_info.get("is_signed") is True
    assert auth_info.get("is_trusted_vendor") is True

    # Scan with scanner.py without signatures
    is_infected = scanner.scan_file(sys.executable, malware_signatures={}, yara_rules=None)
    assert is_infected is False, "Signed vendor binary must return clean"
    
    # Verify it registered into Bloom filter
    py_hash = scanner.get_file_hash(sys.executable)
    assert scanner._global_clean_bloom.contains(py_hash) is True
    print("  -> Certified binary successfully bypassed heuristics and cached in Bloom filter [PASS].")

def test_quarantine_vault_false_positive_workflow():
    print("\n[Test 4] Testing Quarantine Vault False Positive Restoration & Allowlisting...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        vault_dir = Path(tmp_dir) / "vault"
        vault = QuarantineVault(vault_dir=str(vault_dir))
        gatekeeper = AllowlistGatekeeper(allowlist_file=str(Path(tmp_dir) / "gk.json"))

        test_fp_file = Path(tmp_dir) / "driver_tool.dll"
        test_fp_file.write_bytes(b"MZ_DUMMY_DRIVER_INSTALLER_PAYLOAD_FOR_TESTING")
        orig_bytes = test_fp_file.read_bytes()
        fp_hash = hashlib.sha256(orig_bytes).hexdigest()

        # Step 1: File is isolated into vault
        quar_id = vault.isolate_threat(str(test_fp_file), threat_name="Heuristic.Driver.FalsePositive")
        assert not test_fp_file.exists(), "Original file must be removed after isolation"
        
        # Step 2: User triggers 'Mark as False Positive'
        # Restore threat
        restored = vault.restore_threat(quar_id)
        assert restored is True
        assert test_fp_file.exists()
        assert test_fp_file.read_bytes() == orig_bytes

        # Register in hash allowlist
        _hash_allowlist.add_to_allowlist(fp_hash, hash_type="sha256", note="Driver Tool False Positive")
        assert _hash_allowlist.is_allowed(fp_hash) is True

        # Register in Gatekeeper
        gatekeeper.add_hash_to_allowlist(fp_hash)
        gk_verdict = gatekeeper.evaluate_execution_permission(str(test_fp_file))
        assert gk_verdict["verdict"] == "ALLOW"

        # Scanner check
        scanner_verdict = scanner.scan_file(str(test_fp_file), malware_signatures={fp_hash: "Threat"}, yara_rules=None)
        assert scanner_verdict is False, "Restored and allowlisted file must be clean in scanner"

        print("  -> End-to-end Quarantine False Positive workflow verified [PASS].")

        # Cleanup test hash from disk and memory
        with _hash_allowlist._lock:
            _hash_allowlist.sha256_allowlist.discard(fp_hash)
            sfp_file = _hash_allowlist.allowlist_dir / "user_false_positives.sfp"
            if sfp_file.exists():
                lines = [l for l in sfp_file.read_text(encoding="utf-8").splitlines(keepends=True) if fp_hash not in l]
                sfp_file.write_text("".join(lines), encoding="utf-8")

def reset_global_allowlists():
    d = Path("allowlists")
    if d.exists():
        (d / "user_false_positives.fp").write_text("# SecurE Antivirus - MD5 False Positive Allowlist (.fp)\n# Format: <md5_hash> [optional comment / filename]\n", encoding="utf-8")
        (d / "user_false_positives.sfp").write_text("# SecurE Antivirus - SHA-256 False Positive Allowlist (.sfp)\n# Format: <sha256_hash> [optional comment / filename]\n", encoding="utf-8")
    _hash_allowlist.reload_allowlists()

if __name__ == "__main__":
    reset_global_allowlists()
    print("=" * 70)
    print("RUNNING PHASE 1 FALSE POSITIVE RESOLUTION TEST SUITE")
    print("=" * 70)
    try:
        test_hash_allowlist_engine()
        test_scanner_allowlist_precedence()
        test_authenticode_scanner_bypass()
        test_quarantine_vault_false_positive_workflow()
        print("=" * 70)
        print("ALL PHASE 1 TESTS COMPLETED SUCCESSFULLY [PASS]")
        print("=" * 70)
    finally:
        reset_global_allowlists()
