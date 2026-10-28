# Browser Guard: Windows 11 Security Baseline & Anti-Hijack Utility

**Browser Guard** is a native, privacy-first desktop security utility engineered in C# (.NET 8 WPF) for Windows 11. It prevents unwanted browser extensions, homepage/search-engine changes, malicious download installers, and persistent policy hijacks caused by misleading links and bundled adware.

---

## 1. Key Capabilities & Architectural Principles

- **Zero-Knowledge Privacy:** All configuration, baselines, hashes, and audit events are stored strictly locally in `%LocalAppData%\BrowserGuard\`. Browsing history, passwords, cookies, session tokens, or personal identifiers are never inspected, stored, or uploaded.
- **Windows Hello Hardware Protection:** Critical operations require biometric or Windows PIN authentication via `Windows.Security.Credentials.UI.UserConsentVerifier` with a 5-minute in-memory session token. Browser Guard never captures, stores, or logs your PIN.
- **Multi-Browser Support:** Directly inspects Microsoft Edge, Google Chrome, and Mozilla Firefox via documented profile schemas, registry policies, and shortcuts.
- **Audit-First & Reversible Remediation:** Proposes remediations as checklists backed by evidence. Dry-run mode evaluates changes safely without touching files or registry keys. Live remediation creates atomic rollback manifests (`manifest.json` and backup files) before altering state.
- **Safe Download Inspection:** Analyzes newly downloaded executables for Mark-of-the-Web (Zone.Identifier), Authenticode digital signatures, SHA-256 hashes, and queries Microsoft Defender (`MpCmdRun.exe`).

---

## 2. Solution Structure

```
BrowserGuard\
├── BrowserGuard.sln
├── BrowserGuard.Core/               # Reusable Security Engine (.NET 8 Windows 10/11)
│   ├── Auth/                        # Windows Hello UserConsentVerifier & Credential Fallback
│   │   ├── IAuthenticationService.cs
│   │   └── WindowsHelloAuthService.cs
│   ├── Baseline/                    # Baseline Capture, JSON Storage & Differential Evaluation
│   │   └── BaselineManager.cs
│   ├── Models/                      # Clean Domain Models & Contracts
│   │   ├── AppConfig.cs
│   │   ├── BrowserInventory.cs
│   │   ├── DetectionsAndRemediation.cs
│   │   └── EnumsAndTypes.cs
│   ├── Remediation/                 # Reversible Remediation Engine & Rollback Manifests
│   │   ├── RemediationEngine.cs
│   │   └── RollbackEngine.cs
│   ├── Reporting/                   # Sanitized Local JSON & HTML Report Generators
│   │   └── ReportGenerator.cs
│   └── Scanners/                    # Read-Only Modular Scanners
│       ├── ChromiumProfileScanner.cs
│       ├── DownloadSecurityScanner.cs
│       ├── FirefoxProfileScanner.cs
│       ├── InventoryEngine.cs
│       ├── PersistenceScanner.cs
│       ├── PolicyScanner.cs
│       ├── ProxyAndNetworkScanner.cs
│       └── ShortcutScanner.cs
├── BrowserGuard.App/                # Modern Windows 11 Dark WPF Application
│   ├── MainWindow.xaml
│   └── MainWindow.xaml.cs
└── BrowserGuard.Tests/              # Automated Unit & Integration Tests (xUnit)
    ├── BaselineManagerTests.cs
    ├── ChromiumScannerTests.cs
    └── RemediationEngineTests.cs
```

---

## 3. PowerShell Guide: Build, Run, Test, and Rollback

### Prerequisites
- Windows 10 (Build 19041+) or Windows 11
- .NET 8 SDK (Installed at `~/.dotnet` or in system PATH)

### Step 1: Build the Solution
```powershell
$dotnet = "$env:USERPROFILE\.dotnet\dotnet.exe"
& $dotnet build "BrowserGuard\BrowserGuard.sln" -c Release
```

### Step 2: Execute Automated Test Suite
```powershell
& $dotnet test "BrowserGuard\BrowserGuard.Tests\BrowserGuard.Tests.csproj"
```

### Step 3: Launch Browser Guard Application
```powershell
& "BrowserGuard\BrowserGuard.App\bin\Release\net8.0-windows10.0.19041.0\BrowserGuard.App.exe"
```

### Step 4: Reverting Any Changes (Rollback)
All remediation actions save atomic rollback archives under:
`%LocalAppData%\BrowserGuard\Rollbacks\<Timestamp>\manifest.json`

To revert a remediation session programmatically:
```csharp
await BrowserGuard.Core.Remediation.RollbackEngine.RevertRollbackManifestAsync(
    "C:\\Users\\<User>\\AppData\\Local\\BrowserGuard\\Rollbacks\\<Timestamp>\\manifest.json"
);
```

### Step 5: Clean Uninstall
To uninstall Browser Guard and remove all local baselines, logs, and caches:
```powershell
# Terminate any running instance
Stop-Process -Name "BrowserGuard.App" -ErrorAction SilentlyContinue

# Remove local application data (baselines, rollback manifests, reports)
Remove-Item -Path "$env:LOCALAPPDATA\BrowserGuard" -Recurse -Force -ErrorAction SilentlyContinue

# Remove build artifacts
Remove-Item -Path "BrowserGuard\BrowserGuard.App\bin" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "BrowserGuard\BrowserGuard.App\obj" -Recurse -Force -ErrorAction SilentlyContinue
```
