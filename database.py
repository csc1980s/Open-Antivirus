import hashlib
import io
import os
import re
import sys
import zipfile
from urllib.parse import urlparse

import requests

# The path to the malware signature database file
DATABASE_FILE = "malware_database.txt"

# Default source, no key needed: community list updated hourly (MIT license).
# Split into files -aa, -ab, ... of up to FREE_LIST_FILE_SIZE hashes each.
FREE_LIST_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-{}.txt"
FREE_LIST_FILE_SIZE = 131072

# Optional larger source: abuse.ch file exports need a free personal Auth-Key (https://auth.abuse.ch/).
# Since 21 October 2026 the old keyless export URLs answer "410 Gone".
EXPORT_HOST = "mb-api.abuse.ch"
EXPORT_PATH = "/v2/files/exports/"
# Used when only a key is given: hashes added in the last 48 hours, merged into the database
DEFAULT_EXPORT = "recent.csv"

# The credential is stored DPAPI-encrypted, or can be supplied by environment variable
CREDENTIAL_FILE = "abuse_ch_auth.bin"
CREDENTIAL_ENV = "ABUSE_CH_AUTH_KEY"

MIN_SIGNATURES = 1000
_HASH_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")


class AuthKeyError(Exception):
    """The abuse.ch Auth-Key is malformed, unreadable or rejected."""


def parse_credential(text):
    """
    Accepts an Auth-Key, or a full export link copied from the abuse.ch export page.
    Returns (auth_key, export_filename). Links to any other host are refused.
    """
    text = (text or "").strip()
    filename = DEFAULT_EXPORT
    key = text
    if "/" in text:
        url = urlparse(text)
        parts = url.path[len(EXPORT_PATH):].split("/") if url.path.startswith(EXPORT_PATH) else []
        if url.scheme != "https" or url.netloc != EXPORT_HOST or len(parts) != 2:
            raise AuthKeyError(f"That is not an abuse.ch export link (https://{EXPORT_HOST}{EXPORT_PATH}...).")
        key, filename = parts
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,256}", key) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", filename):
        raise AuthKeyError("That does not look like a valid abuse.ch Auth-Key or export link.")
    return key, filename


def save_credential(text):
    """Validates the key or export link and stores it encrypted for the current Windows user."""
    parse_credential(text)
    if sys.platform != "win32":
        raise AuthKeyError(f"Set the {CREDENTIAL_ENV} environment variable instead.")
    import win32crypt
    data = win32crypt.CryptProtectData(text.strip().encode("utf-8"), "SecurE_AbuseCh_Auth", None, None, None, 0)
    with open(CREDENTIAL_FILE, "wb") as f:
        f.write(data)


def load_credential():
    """Returns (auth_key, export_filename), or None if no key is set up."""
    text = os.environ.get(CREDENTIAL_ENV)
    if not text and os.path.exists(CREDENTIAL_FILE):
        try:
            import win32crypt
            with open(CREDENTIAL_FILE, "rb") as f:
                text = win32crypt.CryptUnprotectData(f.read(), None, None, None, 0)[1].decode("utf-8")
        except Exception:
            raise AuthKeyError("The saved abuse.ch Auth-Key cannot be unlocked. Enter it again.") from None
    if not text:
        return None
    return parse_credential(text)


def _fetch_export(key, filename):
    # Errors are re-raised without the URL because it contains the Auth-Key
    try:
        response = requests.get(f"https://{EXPORT_HOST}{EXPORT_PATH}{key}/{filename}", timeout=60)
    except requests.RequestException as e:
        raise RuntimeError(f"Could not reach {EXPORT_HOST} ({type(e).__name__})") from None
    if response.status_code in (401, 403):
        raise AuthKeyError("abuse.ch rejected the Auth-Key. Check it at https://auth.abuse.ch/")
    if response.status_code != 200:
        raise RuntimeError(f"{EXPORT_HOST} returned HTTP {response.status_code} for {filename}")
    return response.content


def _fetch_free_list():
    hashes = set()
    for suffix in ("aa", "ab", "ac", "ad", "ae", "af", "ag", "ah"):
        response = requests.get(FREE_LIST_URL.format(suffix), timeout=60)
        if response.status_code == 404 and hashes:
            break
        response.raise_for_status()
        part = _extract_hashes(response.content)
        hashes |= part
        # A partly filled file is the last current one; later files are stale leftovers
        if len(part) < FREE_LIST_FILE_SIZE:
            break
    return hashes


def _extract_hashes(content):
    """Reads the SHA-256 hashes from a plain-text or CSV export, zipped or not."""
    if zipfile.is_zipfile(io.BytesIO(content)):
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            names = [n for n in zf.namelist() if n.endswith((".txt", ".csv"))]
            if not names:
                raise ValueError("No .txt or .csv file found in ZIP archive")
            content = zf.read(names[0])
    hashes = set()
    for line in content.decode("utf-8", errors="ignore").splitlines():
        if not line.startswith("#"):
            # First match only: in CSV exports sha256_hash comes before free-text columns
            match = _HASH_RE.search(line)
            if match:
                hashes.add(match.group().lower())
    return hashes


def _checksum_matches():
    """True/False against DATABASE_FILE.sha256, or None if there is no checksum file."""
    checksum_file = f"{DATABASE_FILE}.sha256"
    if not os.path.exists(checksum_file):
        return None
    with open(checksum_file, "r", encoding="utf-8") as f:
        expected_hash = f.read().strip().lower()
    h = hashlib.sha256()
    with open(DATABASE_FILE, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest() == expected_hash


def download_database(use_key=True):
    """
    Updates the malware signature database and returns the number of signatures.
    Without an abuse.ch key (or with use_key=False) the free community list is merged into the database. With one,
    a full MalwareBazaar export replaces the database and a "recent" export is merged into it.
    The file is replaced atomically, so a failed update leaves the old database in place.
    """
    credential = load_credential() if use_key else None
    filename = credential[1] if credential else "free community list"
    print(f"Downloading malware signatures ({filename})...")
    hashes = _extract_hashes(_fetch_export(*credential)) if credential else _fetch_free_list()
    if not hashes:
        raise ValueError(f"No SHA-256 signatures found in {filename}")

    merge = credential is None or "recent" in filename.lower()
    if (not merge or credential is None) and len(hashes) < MIN_SIGNATURES:
        raise ValueError(f"Integrity check failed: Expected >= {MIN_SIGNATURES:,} valid SHA-256 signatures, "
                         f"got {len(hashes)}")
    if merge and os.path.exists(DATABASE_FILE):
        if _checksum_matches() is False:
            raise ValueError("Local database failed its checksum, so new signatures were not merged. "
                             f"Delete {DATABASE_FILE} and update again to rebuild it.")
        hashes |= _read_database()

    data = ("# Malware SHA-256 signatures\n"
            + "\n".join(sorted(hashes)) + "\n").encode("utf-8")
    tmp_file = f"{DATABASE_FILE}.tmp"
    try:
        with open(tmp_file, "wb") as f:
            f.write(data)
        os.replace(tmp_file, DATABASE_FILE)
    finally:
        if os.path.exists(tmp_file):
            os.remove(tmp_file)
    db_digest = hashlib.sha256(data).hexdigest()
    with open(f"{DATABASE_FILE}.sha256", "w", encoding="utf-8") as f:
        f.write(db_digest)

    print(f"Malware signature database updated: {len(hashes):,} signatures (SHA-256: {db_digest[:16]}...).")
    return len(hashes)


def _read_database():
    """Tries multiple encodings to handle files saved manually (e.g., from Notepad)."""
    for encoding in ["utf-8-sig", "utf-16"]:
        try:
            with open(DATABASE_FILE, "r", encoding=encoding) as f:
                return {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}
        except UnicodeError:
            continue
    raise ValueError(f"{DATABASE_FILE} is not a readable text file")


def load_database():
    """
    Loads the malware signature database, downloading it first if it is missing.
    The checksum detects on-disk corruption; on a mismatch a new download is attempted.
    """
    if not os.path.exists(DATABASE_FILE):
        download_database()
    elif _checksum_matches() is False:
        print("[Security Warning] Database checksum mismatch detected! Re-downloading...")
        try:
            download_database()
        except Exception as e:
            print(f"[Warning] Could not replace the database: {e}")
    return _read_database()


if __name__ == "__main__":
    download_database()
