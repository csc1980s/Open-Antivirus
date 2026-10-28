@echo off
echo ============================================
echo   False-positive check for a signed installer
echo ============================================
echo.
echo Usage: TEST_NEW_BUILD.bat "path\to\ChromeSetup.exe"
echo A legitimate signed installer should be reported as CLEAN.
echo.

if "%~1"=="" (
    echo [ERROR] Pass the path of an installer to test.
    exit /b 1
)

:: Run from the repository root (this script lives in scripts\)
cd /d "%~dp0.."

echo Testing %~1 with Python...
python -c "import sys, yara; from scanner import scan_file; from database import load_database; sigs = load_database(); rules = yara.compile(filepath='rules/advanced.yar'); result = scan_file(sys.argv[1], sigs, rules); print(f'Detected as malware: {result}'); print('Expected: False')" "%~1"

echo.
echo If the result is FALSE, the fix is working!
echo.
pause
