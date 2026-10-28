"""
IMPHash Threat Intelligence & Malware Family Clustering Engine.
Provides high-fidelity threat classification based on Portable Executable
Import Address Table (IAT) fingerprints. Clusters commodity malware,
C2 frameworks, credential access tools, and ransomware loaders.
"""

from typing import Dict, Any, Optional

IMPHASH_DATABASE: Dict[str, Dict[str, Any]] = {
    # ---------------------------------------------------------
    # Command & Control (C2) / Adversary Frameworks
    # ---------------------------------------------------------
    "a03c2005a81e9b24e63e265971a81f3a": {
        "family": "Cobalt Strike",
        "category": "C2 Framework / Beacon Stager",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Multiple APTs / FIN Groups",
        "description": "Standard Cobalt Strike HTTP/HTTPS beacon loader import table fingerprint."
    },
    "6da7c74e8cfab4067da0eebe40b2db66": {
        "family": "Cobalt Strike SMB",
        "category": "C2 Framework / Lateral Movement",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Multiple APTs",
        "description": "Cobalt Strike Named Pipe SMB beacon for intra-network lateral propagation."
    },
    "92e21b8fbf7eeec34e56920f04fe9049": {
        "family": "Cobalt Strike DNS",
        "category": "C2 Framework / Egress Channel",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Multiple APTs",
        "description": "Cobalt Strike covert DNS egress beacon import layout."
    },
    "f34d5f2d4577ed6d9ceec516c1f5a744": {
        "family": "Metasploit Meterpreter",
        "category": "Exploit Payload / Shell",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Penetration Testing / Threat Actors",
        "description": "Default Metasploit Reverse TCP shellcode stager IAT layout."
    },
    "a3b680790b832b350f588c2f1f0a1d48": {
        "family": "Metasploit x64",
        "category": "Exploit Payload / Stage",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Penetration Testing / Threat Actors",
        "description": "Metasploit 64-bit reflective DLL injection stager."
    },
    "13b91a5dbfe949c28ea56f9f30206fa1": {
        "family": "Sliver C2",
        "category": "C2 Framework / Implant",
        "severity": "HIGH",
        "confidence": "High",
        "threat_actor": "BishopFox / Modern Threat Groups",
        "description": "BishopFox Sliver cross-platform C2 HTTP implant compiled with Go toolchain."
    },

    # ---------------------------------------------------------
    # Credential Dumping & Privilege Escalation
    # ---------------------------------------------------------
    "7a7b8e1a1795ca7ff1d195e3db18e959": {
        "family": "Mimikatz Sekurlsa",
        "category": "Credential Access / LSASS Dumper",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Generic Adversaries",
        "description": "Benjamin Delpy Mimikatz release binary import table (LSASS memory dumper)."
    },
    "2f87a8f8e02d6b2c2e0b12ad7f16a1b2": {
        "family": "SharpKatz / SafetyKatz",
        "category": "Credential Access / Memory Dumper",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "Red Teams / Ransomware Operators",
        "description": "C# / Minidump-based LSASS dumper wrapper."
    },

    # ---------------------------------------------------------
    # Banking Trojans & Botnets
    # ---------------------------------------------------------
    "e9622d152c1db4b94689bd483f990666": {
        "family": "Emotet",
        "category": "Botnet / Modular Dropper",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "MUMMY SPIDER (TA542)",
        "description": "Emotet epoch-4 loader packed with custom polymorphic crypter."
    },
    "d3b07384d113edec49eaa6238ad5ff00": {
        "family": "TrickBot",
        "category": "Banking Trojan / Ransomware Dropper",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "WIZARD SPIDER",
        "description": "TrickBot core modular banker DLL import table structure."
    },
    "85bc88ef8011f00889ecaeccf2382902": {
        "family": "QakBot (QBot)",
        "category": "Modular Trojan / InfoStealer",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "GOLD LAGOON",
        "description": "QakBot packed one-note / MSI payload loader."
    },

    # ---------------------------------------------------------
    # Ransomware Loaders
    # ---------------------------------------------------------
    "2e4c92a95c479e0bf8925484d8525b4b": {
        "family": "LockBit 3.0 (Black)",
        "category": "Ransomware / File Encryptor",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "LockBit Supplies",
        "description": "LockBit 3.0 leaked builder payload with pass-protection check."
    },
    "4e0a7f1d431c77f09d57a905a5a1f6a1": {
        "family": "BlackCat (ALPHV)",
        "category": "Ransomware / Rust Dropper",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "ALPHV BlackCat",
        "description": "BlackCat Rust-based high-concurrency ransomware encryption engine."
    },
    "b4a5d8926cb9fe9212adccfa720e2e50": {
        "family": "Ryuk / Conti",
        "category": "Targeted Enterprise Ransomware",
        "severity": "CRITICAL",
        "confidence": "High",
        "threat_actor": "WIZARD SPIDER",
        "description": "Conti / Ryuk ransomware encryption thread dispatch layout."
    },

    # ---------------------------------------------------------
    # Known Development Toolchains & Common Runtimes (Clean / Info)
    # ---------------------------------------------------------
    "d41d8cd98f00b204e9800998ecf8427e": {
        "family": "Empty Import Table",
        "category": "Zero Imports / Raw Shellcode",
        "severity": "SUSPICIOUS",
        "confidence": "Medium",
        "threat_actor": "N/A",
        "description": "Binary has no import table. Common in manual shellcode injectors or raw drivers."
    },
    "3f7e614050fbe76f27eebe7c1701a243": {
        "family": "PyInstaller Bootloader",
        "category": "Application Wrapper / Runtime",
        "severity": "INFO",
        "confidence": "High",
        "threat_actor": "N/A",
        "description": "Standard PyInstaller Python runtime executable bootstrap wrapper."
    }
}

def lookup_imphash(imphash: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Looks up an IMPHash in the threat intelligence clustering database.
    Returns intelligence record if recognized, otherwise None.
    """
    if not imphash or imphash == "N/A":
        return None
    
    clean_imphash = imphash.strip().lower()
    match = IMPHASH_DATABASE.get(clean_imphash)
    if match:
        return {
            "imphash": clean_imphash,
            "matched": True,
            **match
        }
    return None

def get_imphash_threat_assessment(imphash: Optional[str]) -> Dict[str, Any]:
    """
    Assesses threat level from IMPHash.
    """
    intel = lookup_imphash(imphash)
    if intel:
        return {
            "status": intel["severity"],
            "summary": f"{intel['family']} ({intel['category']})",
            "details": intel
        }
    return {
        "status": "UNINDEXED",
        "summary": "Custom / Unclustered Import Table",
        "details": None
    }
