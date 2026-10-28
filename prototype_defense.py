"""
Original Defensive Prototype: Layered Endpoint Security Engine
Inspired by the core paradigms of PC Matic (Allowlisting), AVG (Multi-engine quarantine),
and Malwarebytes (Behavioral Watchdog & Canary Traps).
Does not use proprietary code or private vendor APIs.
"""

import os
import sys
import json
import time
import hashlib
import threading
from datetime import datetime
from pathlib import Path

# ==============================================================================
# LAYER 1: ALLOWLIST & CODE SIGNING GATEKEEPER (PC Matic SuperShield Paradigm)
# ==============================================================================
class AllowlistGatekeeper:
    """
    Enforces a default-deny posture based on cryptographic hashes and trusted publishers.
    """
    def __init__(self, allowlist_file="allowlist.json"):
        self.allowlist_file = allowlist_file
        self.trusted_hashes = set()
        self.load_allowlist()

    def load_allowlist(self):
        if os.path.exists(self.allowlist_file):
            try:
                with open(self.allowlist_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.trusted_hashes = set(data.get("trusted_hashes", []))
            except Exception as e:
                print(f"[Allowlist] Warning: Could not parse allowlist: {e}")
        else:
            self.trusted_hashes = set()

    def add_hash_to_allowlist(self, file_hash: str):
        self.trusted_hashes.add(file_hash.lower())
        with open(self.allowlist_file, "w", encoding="utf-8") as f:
            json.dump({"trusted_hashes": sorted(list(self.trusted_hashes))}, f, indent=2)

    def evaluate_execution_permission(self, file_path: str) -> dict:
        """
        Determines whether an executable is verified, unknown, or blocked.
        """
        if not os.path.exists(file_path):
            return {"verdict": "ERROR", "reason": "File does not exist"}

        # Calculate SHA256
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        file_hash = h.hexdigest().lower()

        # Check cryptographic allowlist
        if file_hash in self.trusted_hashes:
            return {"verdict": "ALLOW", "reason": "Hash present in local allowlist", "hash": file_hash}

        try:
            from hash_allowlist import _hash_allowlist
            if _hash_allowlist.is_allowed(file_hash):
                return {"verdict": "ALLOW", "reason": "Hash present in ClamAV-style .sfp/.fp allowlist", "hash": file_hash}
        except Exception:
            pass

        # Check cryptographic Authenticode digital signature
        try:
            from authenticode import verify_pe_authenticode
            auth_info = verify_pe_authenticode(file_path)
            if auth_info.get("is_signed") and auth_info.get("is_trusted_vendor"):
                return {
                    "verdict": "ALLOW",
                    "reason": f"Cryptographically Verified Trusted Publisher ({auth_info.get('signer_name')})",
                    "hash": file_hash,
                    "signer": auth_info.get("signer_name")
                }
        except Exception:
            pass

        return {
            "verdict": "UNKNOWN_BLOCK",
            "reason": "Binary is not in allowlist and lacks trusted commercial signature (Default-Deny trigger)",
            "hash": file_hash
        }

# ==============================================================================
# LAYER 2: SECURE ENCRYPTED QUARANTINE VAULT (AES-256-GCM Authenticated Encryption)
# ==============================================================================
class QuarantineVault:
    """
    Safely isolates threats by applying AES-256-GCM authenticated encryption and cataloging
    metadata, preventing accidental execution, tampering, or OS-level file locking.
    Includes strict canonical path validation to prevent path traversal vulnerabilities.
    """
    def __init__(self, vault_dir="quarantine_vault"):
        self.vault_dir = Path(vault_dir).resolve()
        self.catalog_path = self.vault_dir / "vault_catalog.json"
        self.key_file = self.vault_dir / ".vault_key"
        self.xor_legacy_key = 0x5A  # Maintained strictly for backward-compatible restores
        self._ensure_storage()
        self._load_or_generate_key()

    def _ensure_storage(self):
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        if not self.catalog_path.exists():
            with open(self.catalog_path, "w", encoding="utf-8") as f:
                json.dump([], f)

    def _protect_key(self, raw_key: bytes) -> bytes:
        """Protects the 256-bit AES master key with Windows DPAPI (CryptProtectData)."""
        if sys.platform == "win32":
            try:
                import win32crypt
                return win32crypt.CryptProtectData(raw_key, "SecurE_Vault_Master_Key", None, None, None, 0)
            except Exception:
                pass
        return raw_key

    def _unprotect_key(self, stored_data: bytes) -> bytes:
        """Unprotects the 256-bit AES master key using Windows DPAPI (CryptUnprotectData)."""
        if sys.platform == "win32":
            try:
                import win32crypt
                return win32crypt.CryptUnprotectData(stored_data, None, None, None, 0)[1]
            except Exception:
                pass
        return stored_data

    def _load_or_generate_key(self):
        """Generates or loads a persistent 256-bit AES master key protected by DPAPI.

        An existing key file is never overwritten: if it cannot be unlocked (e.g. a different
        Windows user), replacing it would make every vaulted file unrecoverable. The vault is
        left disabled instead (master_key = None) and isolate/restore raise a clear error.
        """
        self.master_key = None
        self.key_error = None
        if self.key_file.exists():
            try:
                data = self.key_file.read_bytes()
                key = self._unprotect_key(data)
                if len(key) != 32:
                    raise ValueError("vault key has unexpected length")
                self.master_key = key
                # If previously stored as plaintext, upgrade to DPAPI encrypted storage
                if data == key and sys.platform == "win32":
                    try:
                        self.key_file.write_bytes(self._protect_key(key))
                    except Exception:
                        pass
            except Exception as e:
                self.key_error = f"Cannot unlock vault key {self.key_file}: {e}"
            return
        # Generate new 256-bit AES key and protect with DPAPI
        key = os.urandom(32)
        try:
            self.key_file.write_bytes(self._protect_key(key))
            self.master_key = key
        except Exception as e:
            # Without a persisted key, anything vaulted now could never be restored
            self.key_error = f"Cannot save vault key {self.key_file}: {e}"

    def _require_key(self) -> bytes:
        if self.master_key is None:
            raise RuntimeError(self.key_error or "Vault key unavailable")
        return self.master_key

    def _encrypt_payload(self, data: bytes) -> bytes:
        """Encrypts data using AES-256-GCM with a unique 96-bit nonce."""
        # No XOR fallback: if AES is unavailable, refuse to vault rather than store weakly
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(self._require_key())
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return b"AESGCM\x01" + nonce + ciphertext

    def _decrypt_payload(self, data: bytes) -> bytes:
        """Decrypts AES-256-GCM payload with legacy XOR fallback support."""
        if data.startswith(b"AESGCM\x01") and len(data) > 19:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM
                aesgcm = AESGCM(self._require_key())
                nonce = data[7:19]
                ciphertext = data[19:]
                return aesgcm.decrypt(nonce, ciphertext, None)
            except Exception as e:
                raise ValueError(f"Vault decryption authentication failed: {e}")
        # Legacy XOR fallback
        return bytes(b ^ self.xor_legacy_key for b in data)

    def isolate_threat(self, file_path: str, threat_name: str = "Generic.Malware") -> str:
        """
        Locks, encrypts, and moves malicious file into the vault with AES-256-GCM.
        """
        target = Path(file_path).resolve()
        if not target.exists():
            raise FileNotFoundError(f"Source file not found: {file_path}")

        raw_bytes = target.read_bytes()
        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        quarantined_filename = f"{file_hash[:16]}.locked"
        destination = self.vault_dir / quarantined_filename

        # Write authenticated encrypted bytes
        encrypted_bytes = self._encrypt_payload(raw_bytes)
        destination.write_bytes(encrypted_bytes)

        # Update metadata catalog
        record = {
            "quarantined_id": quarantined_filename,
            "original_path": str(target),
            "threat_label": threat_name,
            "sha256": file_hash,
            "timestamp": datetime.now().isoformat(),
            "size_bytes": len(raw_bytes)
        }

        with open(self.catalog_path, "r+", encoding="utf-8") as f:
            catalog = json.load(f)
            catalog.append(record)
            f.seek(0)
            json.dump(catalog, f, indent=2)
            f.truncate()

        # Remove original file securely
        target.unlink()
        return quarantined_filename

    def restore_threat(self, quarantined_id: str) -> bool:
        """
        Restores a false positive from the encrypted vault to its original path.
        Validates paths strictly to prevent Path Traversal attacks (CWE-22 / CVSS 9.1).
        """
        with open(self.catalog_path, "r", encoding="utf-8") as f:
            catalog = json.load(f)

        match = next((item for item in catalog if item["quarantined_id"] == quarantined_id), None)
        if not match:
            return False

        vaulted_file = self.vault_dir / quarantined_id
        if not vaulted_file.exists():
            return False

        # --- PATH TRAVERSAL VALIDATION ---
        raw_path = match.get("original_path", "")
        if ".." in raw_path:
            raise ValueError(f"Security Alert: Directory traversal sequence detected in restore path: {raw_path}")

        dest = Path(raw_path).resolve()
        if not dest.is_absolute():
            raise ValueError(f"Security Alert: Relative restore path forbidden: {raw_path}")

        # Disallow writing to critical operating system directories
        sys_root = Path(os.environ.get("SystemRoot", "C:\\Windows")).resolve()
        if sys_root in dest.parents or dest == sys_root:
            raise PermissionError(f"Security Alert: Restoration to system directory is blocked: {dest}")

        # Decrypt payload
        encrypted_bytes = vaulted_file.read_bytes()
        restored_bytes = self._decrypt_payload(encrypted_bytes)

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(restored_bytes)

        vaulted_file.unlink(missing_ok=True)
        remaining = [item for item in catalog if item["quarantined_id"] != quarantined_id]
        with open(self.catalog_path, "w", encoding="utf-8") as f:
            json.dump(remaining, f, indent=2)

        return True

    def get_catalog(self) -> list:
        """Returns the list of currently vaulted items."""
        if not self.catalog_path.exists():
            return []
        try:
            with open(self.catalog_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []

    def delete_threat(self, quarantined_id: str) -> bool:
        """Permanently purges a threat from the vault without restoring."""
        vaulted_file = self.vault_dir / quarantined_id
        if vaulted_file.exists():
            vaulted_file.unlink(missing_ok=True)

        if self.catalog_path.exists():
            try:
                with open(self.catalog_path, "r", encoding="utf-8") as f:
                    catalog = json.load(f)
                remaining = [item for item in catalog if item["quarantined_id"] != quarantined_id]
                with open(self.catalog_path, "w", encoding="utf-8") as f:
                    json.dump(remaining, f, indent=2)
            except Exception:
                pass
        return True

# ==============================================================================
# LAYER 3: CANARY & BEHAVIORAL RANSOMWARE WATCHDOG (Malwarebytes FARFLT Paradigm)
# ==============================================================================
class CanaryRansomwareWatchdog:
    """
    Deploys honeypot files into sensitive directories and monitors modification rates.
    Uses Shannon entropy verification to mathematically distinguish true ransomware
    encryption (AES/RSA/ChaCha20 ciphertext, entropy >= 7.2) from benign user edits,
    office temporary locks, and OneDrive synchronization (entropy < 6.0).
    """
    @staticmethod
    def _default_canary_dir():
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return str(Path(local_app) / "SecurE_Antivirus" / "Canaries")
        return str(Path.home() / ".secure_canary_vault")

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        import math
        entropy = 0.0
        length = len(data)
        for x in range(256):
            p_x = float(data.count(x)) / length
            if p_x > 0:
                entropy -= p_x * math.log(p_x, 2)
        return entropy

    def __init__(self, watch_directories=None):
        self.watch_directories = watch_directories or [self._default_canary_dir()]
        self.canary_names = [".000_decoy_system_note.docx", ".000_canary_vault.xlsx"]
        self.canary_registry = {}  # {filepath: original_sha256}
        self.tripped_canaries = set()
        self.active = False
        self._thread = None

    def deploy_canaries(self):
        """
        Places sentinel honeypot files in monitored sentinel directories.
        """
        self.tripped_canaries.clear()
        for directory in self.watch_directories:
            dir_path = Path(directory)
            try:
                dir_path.mkdir(parents=True, exist_ok=True)
            except Exception:
                continue
            for name in self.canary_names:
                canary_path = dir_path / name
                payload = f"CANARY_TOKEN_{name}_{time.time()}_SECURE_DEFENSE_SENTINEL".encode("utf-8")
                try:
                    canary_path.write_bytes(payload)
                    token_hash = hashlib.sha256(payload).hexdigest()
                    self.canary_registry[str(canary_path)] = token_hash
                except Exception:
                    pass

    def start_monitoring(self, alert_callback):
        self.active = True
        self.deploy_canaries()

        def _monitor_loop():
            while self.active:
                time.sleep(1.0)
                if not self.active:
                    break
                for path_str, orig_hash in list(self.canary_registry.items()):
                    if path_str in self.tripped_canaries:
                        continue
                    try:
                        p = Path(path_str)
                        if not p.exists():
                            # File removed: silently redeploy sentinel without alarming
                            try:
                                name = p.name
                                payload = f"CANARY_TOKEN_{name}_{time.time()}_SECURE_DEFENSE_SENTINEL".encode("utf-8")
                                p.write_bytes(payload)
                                self.canary_registry[path_str] = hashlib.sha256(payload).hexdigest()
                            except Exception:
                                pass
                            continue

                        data = p.read_bytes()
                        current_hash = hashlib.sha256(data).hexdigest()
                        if current_hash != orig_hash:
                            # Verify Shannon entropy to confirm genuine ransomware ciphertext
                            entropy = self.calculate_entropy(data)
                            if entropy >= 7.2:
                                # High-entropy ciphertext confirmed: Genuine ransomware encryption detected
                                if self.active and path_str not in self.tripped_canaries:
                                    self.tripped_canaries.add(path_str)
                                    alert_callback(path_str, "CANARY_ENCRYPTED_RANSOMWARE")
                            else:
                                # Low-entropy edit (benign user modification or sync): update hash peacefully
                                self.canary_registry[path_str] = current_hash
                    except Exception:
                        pass

        self._thread = threading.Thread(target=_monitor_loop, daemon=True)
        self._thread.start()

    def stop_monitoring(self):
        self.active = False
        for path_str in list(self.canary_registry.keys()):
            try:
                Path(path_str).unlink(missing_ok=True)
            except Exception:
                pass
        self.canary_registry.clear()
        self.tripped_canaries.clear()

# ==============================================================================
# LAYER 4: BEHAVIORAL PROCESS LINEAGE WATCHDOG (Macro & Browser Exploit Defense)
# ==============================================================================
class ProcessLineageWatchdog:
    """
    Audits process parent-child execution lineages to identify anomalous process execution
    characteristics (e.g. Office applications or Web Browsers spawning PowerShell or CMD,
    or encoded command execution attempts).
    """
    SUSPICIOUS_PARENTS = {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
        "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe",
        "spoolsv.exe"
    }

    SUSPICIOUS_CHILDREN = {
        "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "certutil.exe", "bitsadmin.exe", "vssadmin.exe",
        "regsvr32.exe", "rundll32.exe"
    }

    def __init__(self):
        self.active = False
        self._thread = None
        self._seen_pids = set()

    def audit_active_lineage(self):
        """
        Scans all currently active processes on the system and returns
        a list of anomalous parent-child relationships or suspicious command lines.
        """
        anomalies = []
        try:
            import psutil
            parent_map = {}
            for proc in psutil.process_iter(['pid', 'name', 'ppid', 'cmdline']):
                try:
                    info = proc.info
                    pid = info['pid']
                    name = (info['name'] or '').lower()
                    ppid = info['ppid']
                    cmdline = ' '.join(info['cmdline'] or []).lower()
                    parent_map[pid] = (name, cmdline)

                    # Check for encoded powershell commands
                    if 'powershell' in name and any(flag in cmdline for flag in ['-enc', '-encodedcommand', 'frombase64string']):
                        anomalies.append({
                            'pid': pid,
                            'name': name,
                            'ppid': ppid,
                            'parent_name': 'Unknown',
                            'severity': 'CRITICAL',
                            'reason': 'Encoded PowerShell Command Execution Detected',
                            'cmdline': cmdline[:120]
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            # Check lineage
            for pid, (child_name, child_cmd) in parent_map.items():
                if child_name in self.SUSPICIOUS_CHILDREN:
                    try:
                        p = psutil.Process(pid)
                        parent = p.parent()
                        if parent:
                            parent_name = parent.name().lower()
                            if parent_name in self.SUSPICIOUS_PARENTS:
                                anomalies.append({
                                    'pid': pid,
                                    'name': child_name,
                                    'ppid': parent.pid,
                                    'parent_name': parent_name,
                                    'severity': 'CRITICAL',
                                    'reason': f'Exploit Lineage: {parent_name} spawned {child_name}',
                                    'cmdline': child_cmd[:120]
                                })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

        except Exception as e:
            print(f"[ProcessWatchdog] Audit error: {e}")

        return anomalies

    def start_monitoring(self, alert_callback):
        """Starts real-time process lineage watchdog background thread."""
        self.active = True
        try:
            import psutil
            self._seen_pids = {p.pid for p in psutil.process_iter(['pid'])}
        except Exception:
            self._seen_pids = set()

        def _lineage_loop():
            import psutil
            while self.active:
                time.sleep(1.5)
                if not self.active:
                    break
                try:
                    current_pids = set()
                    for proc in psutil.process_iter(['pid', 'name', 'ppid', 'cmdline']):
                        try:
                            info = proc.info
                            pid = info['pid']
                            current_pids.add(pid)
                            if pid not in self._seen_pids:
                                self._seen_pids.add(pid)
                                name = (info['name'] or '').lower()
                                cmdline = ' '.join(info['cmdline'] or []).lower()

                                # Immediate check for encoded command execution
                                if 'powershell' in name and any(flag in cmdline for flag in ['-enc', '-encodedcommand', 'frombase64string']):
                                    alert_callback(f"PID {pid} ({name})", "SUSPICIOUS_ENCODED_POWERSHELL")

                                # Check parent lineage
                                if name in self.SUSPICIOUS_CHILDREN:
                                    parent = proc.parent()
                                    if parent and parent.name().lower() in self.SUSPICIOUS_PARENTS:
                                        alert_callback(f"PID {pid} ({name}) spawned by {parent.name()}", "EXPLOIT_PARENT_CHILD_LINEAGE")
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    # Prune old pids
                    self._seen_pids &= current_pids
                except Exception:
                    pass

        self._thread = threading.Thread(target=_lineage_loop, daemon=True)
        self._thread.start()

    def stop_monitoring(self):
        """Stops the lineage watchdog."""
        self.active = False

if __name__ == "__main__":
    print("[*] Initializing Defensive Prototype Suite...")
    gatekeeper = AllowlistGatekeeper()
    vault = QuarantineVault()
    lineage_watchdog = ProcessLineageWatchdog()
    print("[+] Allowlist Gatekeeper, Quarantine Vault & Process Lineage Watchdog initialized successfully.")
