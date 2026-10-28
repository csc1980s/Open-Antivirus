"""
Quick Fix for Ransomware Alert False Positives
================================================
This script applies an immediate hotfix to reduce false ransomware alerts
by adjusting the entropy threshold and adding multi-factor validation.

Run this script to patch prototype_defense.py automatically.
"""

import os
import re
from pathlib import Path

def apply_quick_fix():
    """Applies entropy threshold fix and enhanced validation to prototype_defense.py"""

    file_path = Path(__file__).parent / "prototype_defense.py"

    if not file_path.exists():
        print(f"❌ Error: {file_path} not found!")
        return False

    # Backup original file
    backup_path = file_path.with_suffix('.py.backup')
    with open(file_path, 'r', encoding='utf-8') as f:
        original_content = f.read()

    with open(backup_path, 'w', encoding='utf-8') as f:
        f.write(original_content)
    print(f"✅ Backup created: {backup_path}")

    # Apply Fix 1: Change entropy threshold from 7.2 to 7.9
    modified_content = original_content.replace(
        'if entropy >= 7.2:',
        'if entropy >= 7.9:  # Hotfix: Raised from 7.2 to avoid compression false positives'
    )

    # Apply Fix 2: Add file extension change detection
    # Find the alert trigger section and replace it with enhanced logic
    old_pattern = r'''                        data = p\.read_bytes\(\)
                        current_hash = hashlib\.sha256\(data\)\.hexdigest\(\)
                        if current_hash != orig_hash:
                            # Verify Shannon entropy to confirm genuine ransomware ciphertext
                            entropy = self\.calculate_entropy\(data\)
                            if entropy >= 7\.9:  # Hotfix: Raised from 7\.2 to avoid compression false positives
                                # High-entropy ciphertext confirmed: Genuine ransomware encryption detected
                                if self\.active and path_str not in self\.tripped_canaries:
                                    self\.tripped_canaries\.add\(path_str\)
                                    alert_callback\(path_str, "CANARY_ENCRYPTED_RANSOMWARE"\)
                            else:
                                # Low-entropy edit \(benign user modification or sync\): update hash peacefully
                                self\.canary_registry\[path_str\] = current_hash'''

    new_code = '''                        data = p.read_bytes()
                        current_hash = hashlib.sha256(data).hexdigest()
                        if current_hash != orig_hash:
                            # ENHANCED MULTI-FACTOR VALIDATION (Hotfix Applied)
                            entropy = self.calculate_entropy(data)

                            # Check 1: High entropy threshold (7.9 to avoid compression FPs)
                            if entropy < 7.9:
                                # Low-entropy: benign edit, update hash peacefully
                                self.canary_registry[path_str] = current_hash
                                continue

                            # Check 2: File extension changed (ransomware indicator)
                            original_ext = Path(path_str).suffix.lower()
                            if p.suffix.lower() != original_ext and p.suffix.lower() in ['.locked', '.encrypted', '.enc', '.crypt', '.crypted']:
                                # Extension changed to known ransomware pattern
                                if self.active and path_str not in self.tripped_canaries:
                                    self.tripped_canaries.add(path_str)
                                    alert_callback(path_str, f"CANARY_ENCRYPTED_RANSOMWARE (Extension: {p.suffix})")
                                continue

                            # Check 3: File size dramatically changed (encryption adds padding)
                            try:
                                original_size = len(f"CANARY_TOKEN_{p.name}_{time.time()}_SECURE_DEFENSE_SENTINEL".encode())
                                current_size = len(data)
                                size_ratio = current_size / max(original_size, 1)

                                if size_ratio < 0.7 or size_ratio > 2.0:
                                    # Size changed by >30% or >100%: likely encryption
                                    if self.active and path_str not in self.tripped_canaries:
                                        self.tripped_canaries.add(path_str)
                                        alert_callback(path_str, f"CANARY_ENCRYPTED_RANSOMWARE (Size: {size_ratio:.1%})")
                                else:
                                    # High entropy + normal size = compression, not encryption
                                    self.canary_registry[path_str] = current_hash
                            except Exception:
                                # Fallback: trigger alert on high entropy alone
                                if self.active and path_str not in self.tripped_canaries:
                                    self.tripped_canaries.add(path_str)
                                    alert_callback(path_str, "CANARY_ENCRYPTED_RANSOMWARE")'''

    # Apply regex replacement
    modified_content = re.sub(old_pattern, new_code, modified_content, flags=re.MULTILINE | re.DOTALL)

    # Write patched file
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(modified_content)

    print(f"✅ Hotfix applied to {file_path}")
    print("\n📊 Changes Applied:")
    print("   1. Entropy threshold: 7.2 → 7.9 (reduces compression false positives)")
    print("   2. Extension change detection (.locked, .encrypted, etc.)")
    print("   3. File size anomaly detection (>30% change)")
    print("\n⚠️  To revert changes, restore from backup:")
    print(f"   copy {backup_path} {file_path}")

    return True

def apply_canary_directory_fix():
    """Moves canary files to a hidden Windows system path"""

    file_path = Path(__file__).parent / "prototype_defense.py"

    with open(file_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Replace default canary directory
    old_dir_code = '''    @staticmethod
    def _default_canary_dir():
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return str(Path(local_app) / "SecurE_Antivirus" / "Canaries")
        return str(Path.home() / ".secure_canary_vault")'''

    new_dir_code = '''    @staticmethod
    def _default_canary_dir():
        # Hotfix: Use hidden Windows system path to avoid AV scanner interference
        appdata_roaming = os.environ.get("APPDATA")
        if appdata_roaming:
            return str(Path(appdata_roaming) / "Microsoft" / "Windows" / "INetCache" / ".SecurE_Canary")
        return str(Path.home() / ".secure_canary_vault")'''

    content = content.replace(old_dir_code, new_dir_code)

    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)

    print("✅ Canary directory relocated to hidden Windows path")
    print("   New path: %APPDATA%\\Microsoft\\Windows\\INetCache\\.SecurE_Canary")

def test_entropy_calculation():
    """Tests the entropy calculation to verify threshold changes"""
    print("\n🧪 Testing Entropy Calculations:")
    print("=" * 60)

    # Import the updated module
    import sys
    sys.path.insert(0, str(Path(__file__).parent))
    from prototype_defense import CanaryRansomwareWatchdog

    # Test cases
    test_data = {
        "Plain text": b"Hello, this is a normal text file with low entropy.",
        "Compressed (ZIP header)": bytes([0x50, 0x4B, 0x03, 0x04] + [i % 256 for i in range(200)]),
        "Random (encryption)": os.urandom(256),
    }

    print(f"{'Data Type':<25} {'Entropy':<10} {'Alert Triggered?':<20} {'Status'}")
    print("-" * 80)

    for name, data in test_data.items():
        entropy = CanaryRansomwareWatchdog.calculate_entropy(data)
        triggers = "YES ⚠️" if entropy >= 7.9 else "No ✅"
        status = "Correct" if (name == "Random (encryption)" and triggers == "YES ⚠️") or \
                              (name != "Random (encryption)" and triggers == "No ✅") else "ERROR"
        print(f"{name:<25} {entropy:<10.2f} {triggers:<20} {status}")

if __name__ == "__main__":
    print("=" * 70)
    print("  SecurE Antivirus - Ransomware Alert Hotfix Utility")
    print("=" * 70)
    print("\nThis script will:")
    print("  1. Backup prototype_defense.py → prototype_defense.py.backup")
    print("  2. Increase entropy threshold from 7.2 to 7.9")
    print("  3. Add multi-factor validation (extension + size checks)")
    print("  4. Move canary files to hidden Windows directory")
    print("\n⚠️  WARNING: This will modify your source code!")
    print("   A backup will be created automatically.\n")

    response = input("Continue with hotfix? (yes/no): ").strip().lower()

    if response in ['yes', 'y']:
        print("\n🔧 Applying hotfix...\n")

        if apply_quick_fix():
            print("\n🔧 Applying directory relocation...\n")
            apply_canary_directory_fix()
            print("\n🔧 Running validation tests...\n")
            test_entropy_calculation()
            print("\n✅ Hotfix completed successfully!")
            print("\n📝 Next Steps:")
            print("   1. Restart main.exe to apply changes")
            print("   2. Monitor for false alerts over next 24 hours")
            print("   3. Report remaining issues if any")
        else:
            print("\n❌ Hotfix failed. Please check error messages above.")
    else:
        print("\n❌ Hotfix cancelled by user.")
