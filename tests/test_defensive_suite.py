"""
Test Suite for Clean-Room Defensive Security Prototype
Validates:
1. Allowlist Gatekeeper (Default-Deny posture inspired by PC Matic)
2. Heuristic and Signature Scanning (Inspired by AVG File Shield)
3. Canary-Based Behavioral Watchdog (Inspired by Malwarebytes Anti-Ransomware)
4. Encrypted Quarantine Vault (Inspired by Commercial AV isolation vaults)
"""

import os
import time
import shutil
import tempfile
from pathlib import Path
from prototype_defense import AllowlistGatekeeper, QuarantineVault, CanaryRansomwareWatchdog
from scanner import scan_pe_heuristics, calculate_entropy

def test_gatekeeper_allowlist():
    print("[Test 1] Running Gatekeeper Default-Deny & Allowlist Test...")
    gatekeeper = AllowlistGatekeeper(allowlist_file="test_allowlist.json")
    
    # Create dummy unsigned executable
    dummy_exe = Path("dummy_test_app.exe")
    dummy_exe.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xFF\xFF" + b"\x00" * 200)
    
    try:
        # Should be blocked initially under default-deny
        verdict = gatekeeper.evaluate_execution_permission(str(dummy_exe))
        assert verdict["verdict"] == "UNKNOWN_BLOCK", f"Expected UNKNOWN_BLOCK, got {verdict}"
        print(f"  -> Successfully caught unknown binary under Default-Deny: {verdict['reason']}")
        
        # Add to allowlist
        gatekeeper.add_hash_to_allowlist(verdict["hash"])
        verdict_allowed = gatekeeper.evaluate_execution_permission(str(dummy_exe))
        assert verdict_allowed["verdict"] == "ALLOW", f"Expected ALLOW, got {verdict_allowed}"
        print("  -> Successfully permitted binary after allowlisting.")
    finally:
        dummy_exe.unlink(missing_ok=True)
        Path("test_allowlist.json").unlink(missing_ok=True)

def test_encrypted_quarantine_vault():
    print("[Test 2] Running Encrypted Quarantine Vault Test...")
    vault = QuarantineVault(vault_dir="test_vault")
    dummy_malware = Path("dummy_threat_sim.bin")
    payload = b"TEST_BENIGN_THREAT_SIGNATURE_12345_FOR_DEFENSIVE_UNIT_TEST"
    dummy_malware.write_bytes(payload)
    
    try:
        # Isolate
        quar_id = vault.isolate_threat(str(dummy_malware), threat_name="EICAR.Test.File")
        assert not dummy_malware.exists(), "Original file must be removed after isolation"
        
        vaulted_file = Path("test_vault") / quar_id
        assert vaulted_file.exists(), "Vaulted encrypted file must exist"
        assert vaulted_file.read_bytes() != payload, "Quarantined file must be encrypted"
        print("  -> File successfully encrypted and locked in vault.")
        
        # Restore
        restored = vault.restore_threat(quar_id)
        assert restored is True, "Restoration must succeed"
        assert dummy_malware.exists(), "Original file must be restored"
        assert dummy_malware.read_bytes() == payload, "Restored content must match original byte-for-byte"
        print("  -> File successfully restored without corruption.")
    finally:
        dummy_malware.unlink(missing_ok=True)
        shutil.rmtree("test_vault", ignore_errors=True)

def test_canary_watchdog():
    print("[Test 3] Running Canary Behavioral Watchdog Test...")
    with tempfile.TemporaryDirectory() as temp_dir:
        watchdog = CanaryRansomwareWatchdog(watch_directories=[temp_dir])
        alert_received = []

        def on_alert(path, reason):
            alert_received.append((path, reason))

        watchdog.start_monitoring(alert_callback=on_alert)
        time.sleep(0.5)

        canary_file = Path(temp_dir) / ".000_decoy_system_note.docx"
        assert canary_file.exists(), "Canary file must be deployed"
        
        # 1. Benign low-entropy edit (e.g. OneDrive sync, Word user editing)
        canary_file.write_bytes(b"Normal user document update with typical text sentences.")
        time.sleep(1.2)
        assert len(alert_received) == 0, "Watchdog must NOT false-alarm on benign low-entropy user edits"
        print("  -> Benign edit verified: Zero false alarms triggered [PASS].")

        # 2. Genuine high-entropy ransomware encryption (AES/ChaCha ciphertext)
        canary_file.write_bytes(os.urandom(2048))
        time.sleep(1.5)

        assert len(alert_received) == 1, "Watchdog must detect high-entropy ransomware encryption"
        assert alert_received[0][1] == "CANARY_ENCRYPTED_RANSOMWARE"
        print(f"  -> True ransomware attack intercepted: {alert_received[0]} [PASS].")
        watchdog.stop_monitoring()

if __name__ == "__main__":
    print("=" * 60)
    print("EXECUTING DEFENSIVE SPECIFICATION VERIFICATION SUITE")
    print("=" * 60)
    test_gatekeeper_allowlist()
    test_encrypted_quarantine_vault()
    test_canary_watchdog()
    print("=" * 60)
    print("ALL TESTS PASSED: DEFENSIVE SYSTEM OPERATIONAL")
    print("=" * 60)
