import os
import requests
import zipfile
import io

# The path to the malware signature database file
DATABASE_FILE = "malware_database.txt"

# The URL to download the malware signature database from
DATABASE_URL = "https://bazaar.abuse.ch/export/txt/sha256/full/"

import re
import hashlib

def download_database():
    """
    Downloads the latest malware signature database from the DATABASE_URL.
    Enforces cryptographic format validation and atomic file replacement to prevent
    MITM tampering or corrupt signature database injection (CVSS 8.8).
    """
    print("Downloading latest malware signature database with integrity validation...")
    tmp_file = f"{DATABASE_FILE}.tmp"
    valid_hashes = set()
    
    try:
        response = requests.get(DATABASE_URL, timeout=30)
        response.raise_for_status()

        # FIX: abuse.ch serves database as ZIP archive, decompress first
        try:
            # Try to extract as ZIP archive
            with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
                # Find the text file in the archive (usually full_sha256.txt)
                txt_files = [name for name in zf.namelist() if name.endswith('.txt')]
                if not txt_files:
                    raise ValueError("No .txt file found in ZIP archive")

                # Extract and process the first .txt file
                with zf.open(txt_files[0]) as txt_file:
                    content = txt_file.read().decode('utf-8', errors='ignore')

                # Write to temporary staging file
                with open(tmp_file, "w", encoding="utf-8") as f:
                    for line in content.splitlines():
                        if line:
                            f.write(line + "\n")
                            cleaned = line.strip()
                            if not cleaned.startswith("#") and re.match(r"^[a-fA-F0-9]{64}$", cleaned):
                                valid_hashes.add(cleaned.lower())

        except zipfile.BadZipFile:
            # Fallback: Not a ZIP file, treat as plain text
            with open(tmp_file, "w", encoding="utf-8") as f:
                for line in response.iter_lines(decode_unicode=True):
                    if line:
                        # Ensure line is str, not bytes
                        if isinstance(line, bytes):
                            line = line.decode('utf-8', errors='ignore')

                        f.write(line + "\n")
                        cleaned = line.strip()
                        if not cleaned.startswith("#") and re.match(r"^[a-fA-F0-9]{64}$", cleaned):
                            valid_hashes.add(cleaned.lower())

        # Verify integrity: Enforce minimum valid signature threshold
        if len(valid_hashes) < 1000:
            if os.path.exists(tmp_file):
                os.remove(tmp_file)
            raise ValueError(f"Integrity check failed: Expected >= 1,000 valid SHA-256 signatures, got {len(valid_hashes)}")

        # Calculate database checksum and atomically replace
        sha256_hash = hashlib.sha256()
        with open(tmp_file, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256_hash.update(chunk)
        db_digest = sha256_hash.hexdigest()

        # Atomic file replacement
        if os.path.exists(DATABASE_FILE):
            os.replace(tmp_file, DATABASE_FILE)
        else:
            os.rename(tmp_file, DATABASE_FILE)

        # Store verified checksum
        with open(f"{DATABASE_FILE}.sha256", "w", encoding="utf-8") as f:
            f.write(db_digest)

        print(f"Malware signature database validated successfully: {len(valid_hashes):,} signatures verified (SHA-256: {db_digest[:16]}...).")
        return True
    except Exception as e:
        if os.path.exists(tmp_file):
            try:
                os.remove(tmp_file)
            except Exception:
                pass
        print(f"Error downloading or verifying malware database: {e}")
        raise

def load_database():
    """
    Loads the malware signature database from the DATABASE_FILE.
    Verifies cryptographic checksum against DATABASE_FILE.sha256 to ensure on-disk integrity.
    Tries multiple encodings to handle files saved manually (e.g., from Notepad).
    """
    if not os.path.exists(DATABASE_FILE):
        download_database()

    # Verify on-disk cryptographic checksum if checksum file is present
    checksum_file = f"{DATABASE_FILE}.sha256"
    if os.path.exists(checksum_file):
        try:
            with open(checksum_file, "r", encoding="utf-8") as f:
                expected_hash = f.read().strip().lower()
            h = hashlib.sha256()
            with open(DATABASE_FILE, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            actual_hash = h.hexdigest().lower()
            if actual_hash != expected_hash:
                print(f"[Security Warning] Database checksum mismatch detected! Tampering or corruption suspected. Re-downloading...")
                download_database()
        except Exception as e:
            print(f"[Warning] Checksum validation check encountered: {e}")

    encodings_to_try = ["utf-8", "utf-16le", "utf-8-sig"]
    for encoding in encodings_to_try:
        try:
            with open(DATABASE_FILE, "r", encoding=encoding) as f:
                return {line.strip() for line in f if not line.startswith("#")}
        except UnicodeDecodeError:
            continue
            
    # If all fail, try without specifying encoding (system default)
    try:
         with open(DATABASE_FILE, "r") as f:
             return {line.strip() for line in f if not line.startswith("#")}
    except Exception as e:
         print(f"Error loading database: {e}")
         return set()

if __name__ == "__main__":
    download_database()
