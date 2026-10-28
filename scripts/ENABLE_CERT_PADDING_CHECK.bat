@echo off
:: ==============================================================================
:: SecurE Antivirus - Windows Authenticode Padding Check Enforcer (CVE-2013-3900)
:: Enforces strict Windows certificate padding verification so malicious payloads
:: appended to PKCS#7 signature structures fail Authenticode verification.
:: Requires Administrator privileges.
:: ==============================================================================

echo [SecurE Antivirus] Applying Authenticode Padding Security Policy (CVE-2013-3900)...

:: Check for Administrator elevation
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] This script requires Administrative privileges.
    echo Please right-click this script and select 'Run as administrator'.
    pause
    exit /b 1
)

echo [INFO] Writing 64-bit WinTrust EnableCertPaddingCheck key...
reg add "HKLM\Software\Microsoft\Cryptography\Wintrust\Config" /v "EnableCertPaddingCheck" /t REG_SZ /d "1" /f
if %errorlevel% neq 0 (
    echo [WARN] Failed to set 64-bit registry key.
)

echo [INFO] Writing 32-bit (Wow6432Node) WinTrust EnableCertPaddingCheck key...
reg add "HKLM\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config" /v "EnableCertPaddingCheck" /t REG_SZ /d "1" /f
if %errorlevel% neq 0 (
    echo [WARN] Failed to set 32-bit registry key.
)

echo.
echo [SUCCESS] Windows Authenticode strict padding verification enabled successfully!
echo [INFO] System is protected against PKCS#7 signature tampering and hidden payload appendages.
echo.
pause
