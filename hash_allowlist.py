"""
Hash Allowlist Management System
Compliant with ClamAV .fp (MD5) and .sfp (SHA-256) Allowlist Specifications.
Provides persistent, thread-safe false positive suppression.
"""

import os
import re
import threading
from pathlib import Path
from typing import Dict, Set, Optional


class HashAllowlist:
    """
    Manages false positive hash allowlists.
    Compatible with ClamAV .fp (MD5) and .sfp (SHA-256) formats.
    Entries in allowlists take absolute precedence over malware signatures and heuristics.
    """

    def __init__(self, allowlist_dir: str = "allowlists"):
        self.allowlist_dir = Path(allowlist_dir)
        self.md5_allowlist: Set[str] = set()
        self.sha256_allowlist: Set[str] = set()
        self._lock = threading.Lock()
        self._ensure_storage()
        self.reload_allowlists()

    def _ensure_storage(self):
        """Creates the allowlists directory and default allowlist files if they do not exist."""
        self.allowlist_dir.mkdir(parents=True, exist_ok=True)
        
        fp_file = self.allowlist_dir / "user_false_positives.fp"
        if not fp_file.exists():
            fp_file.write_text(
                "# SecurE Antivirus - MD5 False Positive Allowlist (.fp)\n"
                "# Format: <md5_hash> [optional comment / filename]\n"
                "# Example: d41d8cd98f00b204e9800998ecf8427e  empty_file.bin\n",
                encoding="utf-8"
            )

        sfp_file = self.allowlist_dir / "user_false_positives.sfp"
        if not sfp_file.exists():
            sfp_file.write_text(
                "# SecurE Antivirus - SHA-256 False Positive Allowlist (.sfp)\n"
                "# Format: <sha256_hash> [optional comment / filename]\n"
                "# Example: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty_file.bin\n",
                encoding="utf-8"
            )

    def reload_allowlists(self):
        """Scans the allowlists directory and loads all .fp and .sfp files."""
        with self._lock:
            self.md5_allowlist.clear()
            self.sha256_allowlist.clear()

            if not self.allowlist_dir.exists():
                return

            # 1. Parse all MD5 allowlist files (*.fp)
            for fp_path in self.allowlist_dir.glob("*.fp"):
                try:
                    with open(fp_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            h = self._parse_hash_line(line, expected_len=32)
                            if h:
                                self.md5_allowlist.add(h)
                except Exception as e:
                    print(f"[HashAllowlist] Warning reading {fp_path.name}: {e}")

            # 2. Parse all SHA-256 allowlist files (*.sfp)
            for sfp_path in self.allowlist_dir.glob("*.sfp"):
                try:
                    with open(sfp_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            h = self._parse_hash_line(line, expected_len=64)
                            if h:
                                self.sha256_allowlist.add(h)
                except Exception as e:
                    print(f"[HashAllowlist] Warning reading {sfp_path.name}: {e}")

    @staticmethod
    def _parse_hash_line(line: str, expected_len: int) -> Optional[str]:
        """Extracts and validates a hash string from a file line."""
        clean = line.strip()
        if not clean or clean.startswith("#"):
            return None

        # Support colon-separated (ClamAV format hash:size:name)
        if ":" in clean:
            parts = clean.split(":")
            token = parts[0].strip().lower()
        else:
            # Support whitespace-separated (hash comment)
            parts = clean.split()
            token = parts[0].strip().lower()

        # Validate hex format and length
        if len(token) == expected_len and all(c in "0123456789abcdef" for c in token):
            return token
        return None

    def is_allowed(self, file_hash: str) -> bool:
        """
        Determines whether the provided hash (MD5 or SHA-256) is present in the allowlist.
        """
        if not file_hash:
            return False
        clean = file_hash.strip().lower()
        length = len(clean)

        with self._lock:
            if length == 64:
                return clean in self.sha256_allowlist
            elif length == 32:
                return clean in self.md5_allowlist
        return False

    def add_to_allowlist(self, file_hash: str, hash_type: str = "sha256", note: str = "") -> bool:
        """
        Appends a hash to the appropriate user allowlist file and immediately updates memory.
        """
        if not file_hash:
            return False
        clean = file_hash.strip().lower()
        htype = hash_type.lower()

        # Determine target file and validation length
        if htype == "md5" or len(clean) == 32:
            expected_len = 32
            target_file = self.allowlist_dir / "user_false_positives.fp"
        else:
            expected_len = 64
            target_file = self.allowlist_dir / "user_false_positives.sfp"

        if len(clean) != expected_len or not all(c in "0123456789abcdef" for c in clean):
            raise ValueError(f"Invalid hash format for {htype}: '{file_hash}'")

        with self._lock:
            if expected_len == 64:
                self.sha256_allowlist.add(clean)
            else:
                self.md5_allowlist.add(clean)

            # Append to persistent allowlist file
            try:
                line_entry = f"{clean}"
                if note:
                    safe_note = note.replace("\n", " ").replace("\r", " ").strip()
                    line_entry += f"  # {safe_note}"
                line_entry += "\n"

                with open(target_file, "a", encoding="utf-8") as f:
                    f.write(line_entry)
                return True
            except Exception as e:
                print(f"[HashAllowlist] Error writing to {target_file.name}: {e}")
                return False

    def get_counts(self) -> Dict[str, int]:
        """Returns statistics on active allowlisted entries."""
        with self._lock:
            md5_len = len(self.md5_allowlist)
            sha256_len = len(self.sha256_allowlist)
            return {
                "md5": md5_len,
                "sha256": sha256_len,
                "total": md5_len + sha256_len
            }


# Global instance
_hash_allowlist = HashAllowlist()
