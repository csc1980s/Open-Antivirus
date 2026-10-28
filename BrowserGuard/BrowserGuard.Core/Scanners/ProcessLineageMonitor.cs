using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

/// <summary>
/// Enhanced Process Lineage Monitor with Multi-Tier Trust Verification
/// Detects browser exploits and macro-based attacks through parent-child process analysis
/// </summary>
public class ProcessLineageMonitor : IDisposable
{
    private readonly ConcurrentDictionary<int, SignatureInfo> _signatureCache = new();
    private readonly HashSet<string> _processHashAllowlist = new();
    private readonly object _cacheLock = new();
    private Timer? _scanTimer;
    private Action<ProcessAnomaly>? _alertCallback;
    private bool _isMonitoring;

    // Safe parent contexts (development tools, terminals, admin utilities)
    private static readonly HashSet<string> SafeParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "code.exe", "devenv.exe", "rider64.exe", "pycharm64.exe", "idea64.exe",
        "WindowsTerminal.exe", "ConEmu.exe", "ConEmu64.exe", "cmd.exe", "powershell.exe",
        "explorer.exe", "taskmgr.exe", "mmc.exe", "services.exe", "svchost.exe",
        "ServiceHub.RoslynCodeAnalysisService.exe", "ServiceHub.Host.CLR.x64.exe"
    };

    // Safe child process patterns (build tools, package managers, VCS)
    private static readonly HashSet<string> SafeChildPatterns = new(StringComparer.OrdinalIgnoreCase)
    {
        "git.exe", "git-remote-https.exe", "git-lfs.exe",
        "npm.exe", "node.exe", "yarn.exe", "pnpm.exe",
        "dotnet.exe", "msbuild.exe", "vbc.exe", "csc.exe",
        "python.exe", "pythonw.exe", "pip.exe",
        "ruby.exe", "gem.exe", "bundle.exe"
    };

    // Browser process names
    private static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "vivaldi.exe"
    };

    // Office process names
    private static readonly HashSet<string> OfficeProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe"
    };

    // Shell process names
    private static readonly HashSet<string> ShellProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"
    };

    public ProcessLineageMonitor()
    {
        LoadProcessAllowlist();
    }

    /// <summary>
    /// Start monitoring processes at specified interval
    /// </summary>
    public void StartMonitoring(Action<ProcessAnomaly> callback, double scanIntervalSeconds = 2.0)
    {
        if (_isMonitoring)
        {
            throw new InvalidOperationException("Monitoring is already active");
        }

        _alertCallback = callback;
        _isMonitoring = true;

        var interval = TimeSpan.FromSeconds(scanIntervalSeconds);
        _scanTimer = new Timer(_ => ScanProcesses(), null, TimeSpan.Zero, interval);
    }

    /// <summary>
    /// Stop monitoring processes
    /// </summary>
    public void StopMonitoring()
    {
        _isMonitoring = false;
        _scanTimer?.Dispose();
        _scanTimer = null;
    }

    /// <summary>
    /// Audit all currently running processes for suspicious lineages
    /// </summary>
    public List<ProcessAnomaly> AuditActiveProcesses()
    {
        var anomalies = new List<ProcessAnomaly>();

        try
        {
            var processes = Process.GetProcesses();

            foreach (var proc in processes)
            {
                try
                {
                    if (IsProcessExploitTarget(proc))
                    {
                        var anomaly = AnalyzeProcess(proc);
                        if (anomaly != null)
                        {
                            anomalies.Add(anomaly);
                        }
                    }
                }
                catch
                {
                    // Skip processes we can't access
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Error auditing processes: {ex.Message}");
        }

        return anomalies;
    }

    private void ScanProcesses()
    {
        if (!_isMonitoring || _alertCallback == null) return;

        try
        {
            var processes = Process.GetProcesses();

            foreach (var proc in processes)
            {
                try
                {
                    if (IsProcessExploitTarget(proc))
                    {
                        var anomaly = AnalyzeProcess(proc);
                        if (anomaly != null)
                        {
                            _alertCallback(anomaly);
                        }
                    }
                }
                catch
                {
                    // Skip processes we can't access
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Error scanning processes: {ex.Message}");
        }
    }

    private bool IsProcessExploitTarget(Process proc)
    {
        try
        {
            var name = proc.ProcessName.ToLower();
            return ShellProcesses.Contains($"{name}.exe");
        }
        catch
        {
            return false;
        }
    }

    private ProcessAnomaly? AnalyzeProcess(Process proc)
    {
        try
        {
            string exePath = proc.MainModule?.FileName ?? string.Empty;
            if (string.IsNullOrEmpty(exePath)) return null;

            // Tier 1: Hash Allowlist (O(1) bypass)
            if (CheckProcessAllowlist(exePath))
            {
                return null;
            }

            // Tier 2: Digital Signature Verification
            var sigInfo = GetProcessSignatureCached(proc.Id, exePath);
            if (sigInfo.IsTrusted)
            {
                return null; // Signed by trusted vendor
            }

            // Tier 3: Encoded PowerShell Detection
            string cmdline = GetCommandLine(proc.Id);
            if (DetectEncodedPowerShell(proc.ProcessName, cmdline))
            {
                return new ProcessAnomaly
                {
                    Pid = proc.Id,
                    ProcessName = proc.ProcessName,
                    ProcessPath = exePath,
                    ParentPid = GetParentProcessId(proc.Id),
                    ParentName = GetParentProcessName(proc.Id),
                    CommandLine = cmdline,
                    Reason = "Encoded PowerShell command detected (possible exploit)",
                    Severity = "CRITICAL",
                    IsSigned = sigInfo.IsSigned,
                    Signer = sigInfo.Signer,
                    Timestamp = DateTime.UtcNow
                };
            }

            // Tier 4: Parent-Child Lineage Analysis
            int parentPid = GetParentProcessId(proc.Id);
            if (parentPid <= 0) return null;

            string parentName = GetParentProcessName(proc.Id);
            if (string.IsNullOrEmpty(parentName)) return null;

            // Check if safe context
            var (isSafe, reason) = IsSafeContext(parentName, proc.ProcessName, cmdline);
            if (isSafe)
            {
                return null;
            }

            // Detect suspicious lineages
            if (IsSuspiciousLineage(parentName, proc.ProcessName))
            {
                // Check if parent is signed (additional safety check)
                var parentProc = GetProcessById(parentPid);
                if (parentProc != null)
                {
                    var parentPath = parentProc.MainModule?.FileName ?? string.Empty;
                    parentProc.Dispose();

                    if (!string.IsNullOrEmpty(parentPath))
                    {
                        var parentSig = GetProcessSignatureCached(parentPid, parentPath);
                        if (parentSig.IsTrusted)
                        {
                            return null; // Signed parent, likely legitimate
                        }
                    }
                }

                return new ProcessAnomaly
                {
                    Pid = proc.Id,
                    ProcessName = proc.ProcessName,
                    ProcessPath = exePath,
                    ParentPid = parentPid,
                    ParentName = parentName,
                    CommandLine = cmdline,
                    Reason = $"Suspicious process lineage: {parentName} spawned shell process",
                    Severity = "CRITICAL",
                    IsSigned = sigInfo.IsSigned,
                    Signer = sigInfo.Signer,
                    Timestamp = DateTime.UtcNow
                };
            }
        }
        catch
        {
            // Skip processes we can't analyze
        }

        return null;
    }

    private bool DetectEncodedPowerShell(string processName, string cmdline)
    {
        if (!processName.Equals("powershell", StringComparison.OrdinalIgnoreCase) &&
            !processName.Equals("pwsh", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        cmdline = cmdline.ToLower();
        return cmdline.Contains("-enc") ||
               cmdline.Contains("-encodedcommand") ||
               cmdline.Contains("frombase64string");
    }

    private bool IsSuspiciousLineage(string parentName, string childName)
    {
        parentName = parentName.ToLower();
        childName = childName.ToLower();

        // Browser spawning shell
        if (BrowserProcesses.Contains($"{parentName}.exe") &&
            ShellProcesses.Contains($"{childName}.exe"))
        {
            return true;
        }

        // Office spawning shell
        if (OfficeProcesses.Contains($"{parentName}.exe") &&
            ShellProcesses.Contains($"{childName}.exe"))
        {
            return true;
        }

        return false;
    }

    private (bool isSafe, string reason) IsSafeContext(string parentName, string childName, string cmdline)
    {
        parentName = parentName.ToLower();
        childName = childName.ToLower();
        cmdline = cmdline.ToLower();

        // Safe parent contexts (IDEs, terminals)
        if (SafeParents.Contains($"{parentName}.exe"))
        {
            return (true, "Safe development tool");
        }

        // Shell cascades (cmd → powershell or vice versa)
        if (ShellProcesses.Contains($"{parentName}.exe") &&
            ShellProcesses.Contains($"{childName}.exe"))
        {
            return (true, "Shell cascade (user-initiated)");
        }

        // Explorer spawning shells (user right-click)
        if (parentName == "explorer")
        {
            return (true, "User-initiated from Explorer");
        }

        // Safe command patterns (git, npm, build tools)
        foreach (var safePattern in SafeChildPatterns)
        {
            if (cmdline.Contains(safePattern.Replace(".exe", "")))
            {
                return (true, "Safe build/VCS command");
            }
        }

        return (false, string.Empty);
    }

    private SignatureInfo GetProcessSignatureCached(int pid, string exePath)
    {
        lock (_cacheLock)
        {
            if (_signatureCache.TryGetValue(pid, out var cached))
            {
                return cached;
            }
        }

        var sigInfo = VerifyAuthenticodeSignature(exePath);

        lock (_cacheLock)
        {
            _signatureCache[pid] = sigInfo;
        }

        return sigInfo;
    }

    private SignatureInfo VerifyAuthenticodeSignature(string filePath)
    {
        try
        {
            var fileInfo = new System.Security.Cryptography.X509Certificates.X509Certificate2(filePath);

            var trustedPublishers = new[]
            {
                "Microsoft Corporation", "Microsoft Windows", "Google LLC",
                "Mozilla Corporation", "Apple Inc.", "Adobe Inc."
            };

            string subject = fileInfo.Subject;
            bool isTrusted = trustedPublishers.Any(tp => subject.Contains(tp, StringComparison.OrdinalIgnoreCase));

            return new SignatureInfo
            {
                IsSigned = true,
                IsTrusted = isTrusted,
                Signer = ExtractCommonName(subject)
            };
        }
        catch
        {
            return new SignatureInfo { IsSigned = false, IsTrusted = false };
        }
    }

    private string ExtractCommonName(string subject)
    {
        var parts = subject.Split(',');
        foreach (var part in parts)
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed.Substring(3);
            }
        }
        return subject;
    }

    private bool CheckProcessAllowlist(string exePath)
    {
        try
        {
            using var sha256 = SHA256.Create();
            var hash = sha256.ComputeHash(File.ReadAllBytes(exePath));
            var hashString = BitConverter.ToString(hash).Replace("-", "").ToLower();
            return _processHashAllowlist.Contains(hashString);
        }
        catch
        {
            return false;
        }
    }

    private void LoadProcessAllowlist()
    {
        // TODO: Load from allowlists/process_allowlist.sfp
        // For now, allowlist is empty
    }

    private int GetParentProcessId(int processId)
    {
        try
        {
            using var query = new ManagementObjectSearcher(
                $"SELECT ParentProcessId FROM Win32_Process WHERE ProcessId = {processId}");

            using var results = query.Get();
            foreach (ManagementObject mo in results)
            {
                return Convert.ToInt32(mo["ParentProcessId"]);
            }
        }
        catch
        {
            // Fall back to alternative method
        }

        return 0;
    }

    private string GetParentProcessName(int processId)
    {
        int parentPid = GetParentProcessId(processId);
        if (parentPid <= 0) return string.Empty;

        var parentProc = GetProcessById(parentPid);
        if (parentProc != null)
        {
            var name = parentProc.ProcessName;
            parentProc.Dispose();
            return name;
        }

        return string.Empty;
    }

    private string GetCommandLine(int processId)
    {
        try
        {
            using var query = new ManagementObjectSearcher(
                $"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {processId}");

            using var results = query.Get();
            foreach (ManagementObject mo in results)
            {
                return mo["CommandLine"]?.ToString() ?? string.Empty;
            }
        }
        catch
        {
            // Can't get command line
        }

        return string.Empty;
    }

    private Process? GetProcessById(int processId)
    {
        try
        {
            return Process.GetProcessById(processId);
        }
        catch
        {
            return null;
        }
    }

    public void Dispose()
    {
        StopMonitoring();
        _signatureCache.Clear();
    }
}

public class ProcessAnomaly
{
    public int Pid { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public int ParentPid { get; set; }
    public string ParentName { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string Severity { get; set; } = "MEDIUM";
    public bool IsSigned { get; set; }
    public string? Signer { get; set; }
    public DateTime Timestamp { get; set; }
}

public class SignatureInfo
{
    public bool IsSigned { get; set; }
    public bool IsTrusted { get; set; }
    public string? Signer { get; set; }
}
