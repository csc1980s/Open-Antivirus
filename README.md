# Open-Antivirus

An open-source, layered, Windows-focused antivirus prototype written in Python (the app window is titled "SecurE Antivirus"), plus **BrowserGuard**, a companion .NET 8 app that detects and reverses browser hijacks.

> **Status:** educational / experimental. This is not a replacement for Microsoft Defender or a commercial endpoint product.

## Features

- **Signature scanning:** SHA-256 lookup against a free community malware list, or [MalwareBazaar](https://bazaar.abuse.ch/) with an optional key.
- **YARA rules:** custom rules in [`rules/`](rules/).
- **PE heuristics:** section entropy, import-hash (imphash) intelligence, and Authenticode signature checks to reduce false positives on signed installers.
- **Allowlisting:** SHA-256/MD5 false-positive lists in [`allowlists/`](allowlists/) and a Bloom filter of known-clean files.
- **Encrypted quarantine vault:** AES-256-GCM, with the key protected by Windows DPAPI.
- **Ransomware canaries & browser exploit guard:** watches for mass renames and suspicious browser child processes.
- **BrowserGuard (C#):** audits extensions, policies, shortcuts, proxies and persistence for Edge, Chrome and Firefox, with rollback. See [`BrowserGuard/README.md`](BrowserGuard/README.md).

## Requirements

- Windows 10/11
- Python 3.10+
- .NET 8 SDK (BrowserGuard only)

## Getting started

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

### Malware signatures

Click **Update Definitions**; no account or key is needed. The app also downloads them on the first scan and updates daily while it is open. The default source is [malicious-hash](https://github.com/romainmarcoux/malicious-hash) (MIT license, about 80,000 hashes, updated hourly). Each update is added to your existing database.

Optionally, use the much larger [MalwareBazaar](https://bazaar.abuse.ch/) list. Create a free Auth-Key at <https://auth.abuse.ch/>, click the **🔑** button and paste either:

- the full SHA256 download link from the [export page](https://bazaar.abuse.ch/export/) while logged in, which gets the complete list, or
- just the Auth-Key, which adds only hashes from the last 48 hours.

The key is stored encrypted for your Windows account in `abuse_ch_auth.bin`. Delete that file to go back to the free list. You can set the `ABUSE_CH_AUTH_KEY` environment variable instead.

Signatures are saved in `malware_database.txt`. That file, the key, the hash cache and the quarantine vault are created locally and are git-ignored.

### Optional hardening

[`scripts/ENABLE_CERT_PADDING_CHECK.bat`](scripts/ENABLE_CERT_PADDING_CHECK.bat) turns on Windows' strict Authenticode padding check (CVE-2013-3900). It edits `HKLM` and must be run as Administrator.

## Building an executable

```powershell
pip install pyinstaller
pyinstaller main.spec          # single-file build -> dist\main.exe
pyinstaller main_onedir.spec   # folder build (starts faster)
```

## Tests

```powershell
pip install pytest
python -m pytest tests
```

Some tests inspect the live system (processes, signatures) and are Windows-only.

## Project layout

| Path | Purpose |
|---|---|
| `main.py` | Tkinter GUI / entry point |
| `scanner.py` | Scan pipeline (hash, YARA, PE heuristics, cache) |
| `database.py` | Signature download and integrity check |
| `prototype_defense.py` | Allowlist gatekeeper, quarantine vault, canaries |
| `browser_exploit_guard.py` | Browser child-process monitor |
| `authenticode.py`, `hash_allowlist.py`, `imphash_intelligence.py`, `bloom_filter.py` | Supporting engines |
| `rules/` | YARA rules |
| `allowlists/` | False-positive allowlist templates |
| `BrowserGuard/` | .NET 8 browser-hijack auditing app |
| `docs/dev-notes/` | Design notes and change logs from development |
| `docs/legacy-patches/` | One-off migration scripts kept for history (already applied) |

## License

[MIT](LICENSE)

## Disclaimer

This software can quarantine and modify files on your system. Use it at your own risk, and test in a VM first.
