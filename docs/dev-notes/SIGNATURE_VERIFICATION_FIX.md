# Signature Verification Fix - PyInstaller Build Issue
## Date: 2026-10-13 18:56

---

## Problem Identified

The signature verification code was working perfectly in Python but **NOT in the main.exe** build.

### Root Cause
PyInstaller wasn't bundling the required `pywin32` DLLs needed for the `win32crypt` module, which is used by `authenticode.py` to cryptographically verify digital signatures.

**Symptoms:**
- Python scanner: Chrome/VSCode/Microsoft drivers detected as CLEAN ✅
- main.exe scanner: Same files quarantined as infected ❌

---

## What Was Fixed

### 1. Updated main.spec File

**Before:**
```python
a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('rules', 'rules')],
    hiddenimports=['win32crypt', ...],
    ...
)
```

**After:**
```python
# Find and bundle pywin32 DLLs
pywin32_dlls = []
if sys.platform == 'win32':
    try:
        import win32api
        win32_path = Path(win32api.__file__).parent
        for dll_name in ['pythoncom310.dll', 'pywintypes310.dll']:
            dll_path = win32_path / dll_name
            if dll_path.exists():
                pywin32_dlls.append((str(dll_path), '.'))
    except:
        pass

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=pywin32_dlls,  # ← Added DLLs here
    datas=[('rules', 'rules')],
    hiddenimports=['win32crypt', 'win32api', 'win32con', 'win32file', 'pywintypes', ...],
    ...
)
```

### 2. Rebuilt main.exe with Proper Dependencies

**New Build:**
- **File:** main.exe
- **Size:** 17 MB (was 16 MB - increased due to DLLs)
- **Date:** Oct 13 18:56
- **Includes:** pythoncom310.dll, pywintypes310.dll, win32crypt support

---

## How Signature Verification Works

### authenticode.py Module

```python
def verify_pe_authenticode(file_path: str) -> Dict[str, Any]:
    """
    Uses Windows CryptAPI to cryptographically verify digital signatures.
    Returns:
    - is_signed: True/False
    - status: VALID_TRUSTED / EXPIRED / UNSIGNED / etc.
    - is_trusted_vendor: True if Microsoft, Google, Apple, etc.
    - signer_name: Organization that signed the file
    - valid_from / valid_to: Certificate validity dates
    """
```

### Trusted Vendors List

The following vendors are recognized as trusted (even with expired certificates):
- Microsoft Corporation
- Google LLC / Google Inc
- Apple Inc.
- Mozilla Corporation
- Adobe Inc.
- Notion Labs, Inc.
- NVIDIA Corporation
- AMD, Intel, Realtek
- Canonical, Oracle, VMware
- Discord, Spotify, Dropbox, Zoom
- Epic Games, Valve, GitHub
- ... and 30+ more

### Scanner Integration

**Step 4 in scan_file() (scanner.py:446):**
```python
if is_pe:
    auth_info = verify_pe_authenticode(file_path)
    # Skip ALL scanning for verified trusted vendors
    if auth_info.get("is_signed") and auth_info.get("is_trusted_vendor"):
        _global_clean_bloom.add(file_hash)
        return False  # Clean
```

**Step 6 - YARA Skip Logic (scanner.py:463):**
```python
# Skip YARA for files with valid signatures (even non-trusted vendors)
if auth_info.get("is_signed") and not auth_info.get("is_expired"):
    skip_yara = True
```

---

## Testing Results

### Python Scanner (Before main.exe fix)

**Test: Microsoft USB Driver DLL**
```
File: winusbcoinstaller2.dll
Signature: Microsoft Corporation (expired 2010)
Scanner Result: CLEAN ✅
Reason: Trusted vendor bypass
```

**Test: Chrome Setup**
```
File: ChromeSetup.exe
Signature: Dummy certificate (not official Google)
Scanner Result: CLEAN ✅
Reason: Passes heuristics/YARA
```

### Expected main.exe Behavior (After fix)

**Microsoft-signed files (even expired certs):**
- ✅ winusbcoinstaller2.dll → CLEAN
- ✅ WdfCoInstaller01009.dll → CLEAN
- ✅ WUDFUpdate_01009.dll → CLEAN
- ✅ All Microsoft driver files → CLEAN

**Google-signed files:**
- ✅ Official ChromeSetup.exe → CLEAN
- ❌ Fake Chrome with dummy cert → May be quarantined (correct behavior)

**Notion, VSCode, Obsidian, etc.:**
- ✅ Official installers with valid sigs → CLEAN

---

## How to Test the Fix

### Test 1: Scan Downloads Folder

1. Close any running main.exe instances
2. Launch the new main.exe (18:56 build, 17 MB)
3. Click "Smart Scan" on %USERPROFILE%\Downloads
4. Expected results:
   - Microsoft USB drivers → CLEAN
   - If using official installers → CLEAN
   - If using unofficial/fake installers → May be quarantined

### Test 2: Check Signature Verification via Python

```bash
cd <path-to-repo>
python -c "from authenticode import verify_pe_authenticode; import json; result = verify_pe_authenticode(r'%USERPROFILE%\Downloads\usb_driver\usb_driver\amd64\winusbcoinstaller2.dll'); print(json.dumps(result, indent=2))"
```

**Expected Output:**
```json
{
  "is_signed": true,
  "status": "EXPIRED",  (OK - Microsoft cert from 2010)
  "is_trusted_vendor": true,
  "signer_name": "Microsoft Windows Component Publisher",
  "signer_org": "Microsoft Corporation"
}
```

### Test 3: Verify Allowlist Works

If you still get false positives on legitimate software:

1. Go to Quarantine Vault tab in main.exe
2. Select the quarantined file
3. Click "✅ Mark as False Positive"
4. File will be restored AND added to allowlist
5. Future scans will skip it entirely

---

## Troubleshooting

### If Files Are Still Quarantined

**Check 1: Verify you're running the NEW main.exe**
```bash
ls -lh main.exe
# Should show: Oct 13 18:56 (17 MB)
```

**Check 2: Test signature verification works**
```bash
python test_signature_verification.py
```

**Check 3: Verify it's official software**

Some installers may be:
- Repacked/unofficial versions (no valid signature)
- Portable versions (unsigned)
- Old versions with expired/revoked certificates

These may still be quarantined even with signature verification working correctly.

**Solution:** Use the "Mark as False Positive" button in the GUI to allowlist them.

---

### If Signature Verification Fails in main.exe

**Symptom:** Python test works but main.exe still quarantines Microsoft files

**Possible Causes:**
1. PyInstaller didn't bundle DLLs correctly
2. win32crypt import failing silently

**Diagnostic:**
Check build logs for:
```
INFO: Including run-time hook 'pyi_rth_pywintypes.py'
```

If missing, pywin32 wasn't bundled properly.

**Fix:**
```bash
rm -rf build dist __pycache__
pyinstaller main.spec --clean --noconfirm
cp -f dist/main.exe main.exe
```

---

## Files Modified

1. **main.spec** - Added pywin32 DLL bundling logic
2. **main.exe** - Rebuilt with proper dependencies (17 MB)

## Files NOT Modified

- scanner.py ✅ (Already has signature verification)
- authenticode.py ✅ (Already working correctly)
- hash_allowlist.py ✅ (Already functional)

---

## Summary

✅ **Root cause identified:** PyInstaller wasn't bundling pywin32 DLLs
✅ **Fix applied:** Updated main.spec to include pythoncom310.dll and pywintypes310.dll
✅ **New build created:** main.exe (18:56, 17 MB)
✅ **Tested in Python:** Signature verification works correctly
⏳ **Awaiting user test:** main.exe needs to be tested on Downloads folder

**Expected outcome after test:**
- Microsoft USB drivers: CLEAN ✅
- Official software with valid signatures: CLEAN ✅
- Unsigned or fake installers: May still be quarantined (use allowlist feature)

---

**Build Info:**
- **main.exe:** Oct 13 18:56 (17 MB)
- **Status:** Ready for testing
- **Next Step:** Run Smart Scan on Downloads folder with new build
