"""
Authenticode Code Signing Verification Engine.
Cryptographically verifies digital certificates embedded in Portable Executable (PE) binaries
using kernel-level Windows WinTrust API (WinVerifyTrust) via ctypes and CryptAPI.
Enforces root CA trust, digest verification, and vendor reputation checks to eliminate
heuristic false positives on certified commercial applications.
"""

import sys
import ctypes
from ctypes import wintypes
import datetime
from pathlib import Path
from typing import Dict, Any, Optional

# Well-known, high-reputation vendor organizations
KNOWN_TRUSTED_VENDORS = {
    "microsoft corporation",
    "microsoft windows",
    "google llc",
    "google inc",
    "apple inc.",
    "mozilla corporation",
    "python software foundation",
    "github, inc.",
    "valve corp.",
    "adobe inc.",
    "notion labs, inc.",
    "slack technologies, llc",
    "oracle america, inc.",
    "jetbrains s.r.o.",
    "cisco systems, inc.",
    "intel corporation",
    "nvidia corporation",
    "advanced micro devices, inc.",
    "canonical ltd.",
    "canonical group limited",
    "vmware, inc.",
    "broadcom",
    "zoom video communications, inc.",
    "brave software, inc.",
    "spotify ab",
    "dropbox, inc.",
    "discord inc.",
    "epic games tools llc",
    "epic games, inc.",
    "amazon.com services llc",
    "wireshark foundation",
    "realtek semiconductor corp.",
    "logitech inc.",
    "dell inc.",
    "hp inc.",
    "lenovo"
}

# ==============================================================================
# WINTRUST CTYPES DEFINITIONS (Windows Kernel-Level Verification)
# ==============================================================================
if sys.platform == "win32":
    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", wintypes.BYTE * 8)
        ]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2
    WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID(
        0x00AAC56B, 0xCD44, 0x11d0, (wintypes.BYTE * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
    )

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.c_void_p)
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p)
        ]

    def verify_authenticode_signature(file_path: str) -> bool:
        """
        Direct kernel-level validation via WinVerifyTrust in wintrust.dll.
        Returns True if the binary has an Authenticode signature trusted by Windows root CAs.
        """
        path_obj = Path(file_path)
        if not path_obj.exists() or not path_obj.is_file():
            return False

        try:
            file_info = WINTRUST_FILE_INFO()
            file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
            file_info.pcwszFilePath = str(path_obj.resolve())
            file_info.hFile = None
            file_info.pgKnownSubject = None

            wintrust_data = WINTRUST_DATA()
            wintrust_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
            wintrust_data.pPolicyCallbackData = None
            wintrust_data.pSIPClientData = None
            wintrust_data.dwUIChoice = 2  # WTD_UI_NONE
            wintrust_data.fdwRevocationChecks = 0  # WTD_REVOKE_NONE
            wintrust_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
            wintrust_data.pFile = ctypes.pointer(file_info)
            wintrust_data.dwStateAction = 1  # WTD_STATEACTION_VERIFY
            wintrust_data.hWVTStateData = None
            wintrust_data.pwszURLReference = None
            wintrust_data.dwProvFlags = 0x00000080  # WTD_LIFETIME_SIGNING_FLAG

            action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2
            wintrust = ctypes.windll.wintrust
            status = wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wintrust_data))

            # Release WinTrust state handle
            wintrust_data.dwStateAction = 2  # WTD_STATEACTION_CLOSE
            wintrust.WinVerifyTrust(None, ctypes.byref(action_guid), ctypes.byref(wintrust_data))

            return status == 0
        except Exception:
            return False
else:
    def verify_authenticode_signature(file_path: str) -> bool:
        return False


def verify_pe_authenticode(file_path: str) -> Dict[str, Any]:
    """
    Cryptographically inspects the digital signature of a PE file using WinVerifyTrust
    and extracts comprehensive certificate metadata (signer name, issuer, dates) via CryptAPI.
    """
    path_obj = Path(file_path)
    if not path_obj.exists():
        return {
            "is_signed": False,
            "status": "FILE_NOT_FOUND",
            "signer_name": None,
            "error": "File does not exist"
        }

    if sys.platform != "win32":
        return {
            "is_signed": False,
            "status": "UNSUPPORTED_PLATFORM",
            "signer_name": None,
            "error": "WinTrust Authenticode verification is only supported on Windows"
        }

    # 1. Authoritative WinVerifyTrust check
    trust_verified = verify_authenticode_signature(str(path_obj))

    # 2. Extract certificate metadata via Windows CryptAPI
    signer_name = "Unknown Signer"
    signer_org = ""
    subject_dn = ""
    issuer_dn = ""
    valid_from = None
    valid_to = None
    is_expired = False
    serial = "N/A"
    is_signed = False

    try:
        import win32crypt
        CERT_QUERY_OBJECT_FILE = 1
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
        CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1

        res = win32crypt.CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            str(path_obj.resolve()),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0
        )
        cert_store = res.get("CertStore")
        if cert_store:
            certs = list(cert_store.CertEnumCertificatesInStore())
            if certs:
                is_signed = True
                primary_cert = certs[0]
                subject_dn = win32crypt.CertNameToStr(primary_cert.Subject, 3, 1)
                issuer_dn = win32crypt.CertNameToStr(primary_cert.Issuer, 3, 1)

                for part in subject_dn.split(","):
                    part = part.strip()
                    if part.startswith("CN="):
                        signer_name = part[3:].strip('"')
                    elif part.startswith("O="):
                        signer_org = part[2:].strip('"')

                valid_from = primary_cert.NotBefore
                valid_to = primary_cert.NotAfter
                now = datetime.datetime.now(datetime.timezone.utc)
                is_expired = now > valid_to if valid_to else False

                if hasattr(primary_cert, "SerialNumber") and isinstance(primary_cert.SerialNumber, bytes):
                    serial = primary_cert.SerialNumber.hex()
    except Exception as e:
        err_str = str(e)
        if "Cannot find the requested object" in err_str:
            is_signed = False
        else:
            # Corrupted PKCS7 header
            if not trust_verified:
                return {
                    "is_signed": False,
                    "status": "CORRUPT_OR_TAMPERED",
                    "signer_name": None,
                    "error": err_str
                }

    display_name = signer_org if signer_org and (signer_name == "Unknown Signer" or len(signer_name) < 3) else signer_name

    # Check vendor against KNOWN_TRUSTED_VENDORS
    subject_lower = (subject_dn + " " + signer_name + " " + signer_org).lower()
    is_trusted = any(vendor in subject_lower for vendor in KNOWN_TRUSTED_VENDORS)

    if trust_verified:
        is_signed = True
        status = "VALID_TRUSTED" if is_trusted else "VALID_UNVERIFIED_ROOT"
    elif is_signed:
        status = "EXPIRED" if is_expired else "UNTRUSTED_OR_REVOKED"
    else:
        status = "UNSIGNED"

    return {
        "is_signed": is_signed,
        "trust_verified": trust_verified,
        "status": status,
        "signer_name": display_name,
        "signer_org": signer_org,
        "subject": subject_dn,
        "issuer": issuer_dn,
        "valid_from": valid_from.isoformat() if valid_from else None,
        "valid_to": valid_to.isoformat() if valid_to else None,
        "is_expired": is_expired,
        "is_trusted_vendor": is_trusted,
        "serial_number": serial
    }
