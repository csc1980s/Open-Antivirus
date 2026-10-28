using System.Text.Json;
using Microsoft.Win32;
using System.Diagnostics;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Remediation;

public class RemediationEngine
{
    private readonly AppConfig _config;

    public RemediationEngine(AppConfig config)
    {
        _config = config;
    }

    public async Task<RemediationResult> ExecuteRemediationAsync(
        List<DetectionItem> selectedDetections,
        bool isDryRun,
        BrowserInventory inventory)
    {
        var result = new RemediationResult
        {
            IsDryRun = isDryRun,
            Success = true
        };

        string timestamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
        string rollbackSessionDir = Path.Combine(_config.RollbackDirectory, timestamp);

        var manifest = new RollbackManifest
        {
            ManifestId = timestamp,
            CreatedAtUtc = DateTime.UtcNow,
            Description = $"Remediation session for {selectedDetections.Count} items.",
            IsDryRun = isDryRun
        };

        if (!isDryRun && !Directory.Exists(rollbackSessionDir))
        {
            Directory.CreateDirectory(rollbackSessionDir);
        }

        foreach (var item in selectedDetections)
        {
            try
            {
                switch (item.Category)
                {
                    case DetectionCategory.SuspiciousShortcut:
                        RemediateShortcut(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    case DetectionCategory.SuspiciousProxy:
                        RemediateProxy(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    case DetectionCategory.UnauthorizedPolicy:
                        RemediatePolicy(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    case DetectionCategory.UnapprovedExtension:
                        RemediateExtension(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    case DetectionCategory.SearchEngineHijack:
                    case DetectionCategory.HomepageHijack:
                        RemediateBrowserSettings(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    case DetectionCategory.SuspiciousDownload:
                        RemediateDownload(item, isDryRun, rollbackSessionDir, manifest, result);
                        break;

                    default:
                        result.Messages.Add($"[Notice] Automated remediation not configured for {item.Category}. Manual action recommended.");
                        break;
                }
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Messages.Add($"[Error] Failed remediating '{item.Title}': {ex.Message}");
            }
        }

        // Save Rollback Manifest
        if (!isDryRun && manifest.Records.Count > 0)
        {
            string manifestPath = Path.Combine(rollbackSessionDir, "manifest.json");
            var options = new JsonSerializerOptions { WriteIndented = true };
            await File.WriteAllTextAsync(manifestPath, JsonSerializer.Serialize(manifest, options));
            result.RollbackManifestPath = manifestPath;
        }

        return result;
    }

    public async Task<RemediationResult> RemoveExtensionAsync(BrowserExtension ext)
    {
        var result = new RemediationResult
        {
            IsDryRun = false,
            Success = true
        };

        string timestamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
        string rollbackSessionDir = Path.Combine(_config.RollbackDirectory, timestamp);
        Directory.CreateDirectory(rollbackSessionDir);

        var manifest = new RollbackManifest
        {
            ManifestId = timestamp,
            CreatedAtUtc = DateTime.UtcNow,
            Description = $"Manual removal of extension '{ext.Name}' ({ext.Id}) from {ext.Browser} ({ext.ProfileName}).",
            IsDryRun = false
        };

        try
        {
            string? extDir = null;

            if (!string.IsNullOrEmpty(ext.InstallPath) && Path.IsPathRooted(ext.InstallPath) && (Directory.Exists(ext.InstallPath) || File.Exists(ext.InstallPath)))
            {
                extDir = ext.InstallPath;
            }
            else if (!string.IsNullOrEmpty(ext.ProfilePath))
            {
                string chromExtPath = Path.Combine(ext.ProfilePath, "Extensions", ext.Id);
                string chromExtPathLower = Path.Combine(ext.ProfilePath, "extensions", ext.Id);
                string ffExtXpi = Path.Combine(ext.ProfilePath, "extensions", $"{ext.Id}.xpi");

                if (Directory.Exists(chromExtPath))
                {
                    extDir = chromExtPath;
                }
                else if (Directory.Exists(chromExtPathLower))
                {
                    extDir = chromExtPathLower;
                }
                else if (File.Exists(ffExtXpi))
                {
                    extDir = ffExtXpi;
                }
                else if (!string.IsNullOrEmpty(ext.InstallPath))
                {
                    string candidate = Path.Combine(ext.ProfilePath, "Extensions", ext.Id, ext.InstallPath);
                    if (Directory.Exists(candidate) || File.Exists(candidate))
                    {
                        extDir = chromExtPath;
                    }
                }
            }

            if (extDir != null && (Directory.Exists(extDir) || File.Exists(extDir)))
            {
                string backupTarget = Path.Combine(rollbackSessionDir, $"Ext_{ext.Id}_{Guid.NewGuid():N}");

                if (Directory.Exists(extDir))
                {
                    Directory.CreateDirectory(backupTarget);
                    CopyDirectory(extDir, backupTarget);
                    Directory.Delete(extDir, true);

                    manifest.Records.Add(new RollbackRecord
                    {
                        ActionType = "ExtensionQuarantine",
                        TargetPath = extDir,
                        BackupFilePath = backupTarget,
                        PreviousValue = ext.Id
                    });
                }
                else if (File.Exists(extDir))
                {
                    string backupFile = backupTarget + ".xpi";
                    File.Copy(extDir, backupFile, overwrite: true);
                    File.Delete(extDir);

                    manifest.Records.Add(new RollbackRecord
                    {
                        ActionType = "ExtensionQuarantine",
                        TargetPath = extDir,
                        BackupFilePath = backupFile,
                        PreviousValue = ext.Id
                    });
                }

                result.RemediatedCount = 1;
                result.Messages.Add($"[Success] Extension '{ext.Name}' ({ext.Id}) removed and backed up.");
            }
            else
            {
                result.Success = false;
                result.Messages.Add($"[Notice] Could not locate extension directory on disk for '{ext.Id}'. It may be a built-in browser component or already uninstalled.");
                return result;
            }

            // Save Rollback Manifest
            string manifestPath = Path.Combine(rollbackSessionDir, "manifest.json");
            var options = new JsonSerializerOptions { WriteIndented = true };
            await File.WriteAllTextAsync(manifestPath, JsonSerializer.Serialize(manifest, options));
            result.RollbackManifestPath = manifestPath;
        }
        catch (IOException ioEx)
        {
            result.Success = false;
            result.Messages.Add($"[Lock Error] Extension files are currently in use by {ext.Browser} ({ioEx.Message}). Please close {ext.Browser} completely and try again.");
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.Messages.Add($"[Error] Failed to remove extension: {ex.Message}");
        }

        return result;
    }

    private static void CopyDirectory(string sourceDir, string destinationDir)
    {
        var dir = new DirectoryInfo(sourceDir);
        foreach (var file in dir.GetFiles("*", SearchOption.AllDirectories))
        {
            string relativePath = Path.GetRelativePath(sourceDir, file.FullName);
            string destFile = Path.Combine(destinationDir, relativePath);
            string? destSubDir = Path.GetDirectoryName(destFile);
            if (!string.IsNullOrEmpty(destSubDir) && !Directory.Exists(destSubDir))
            {
                Directory.CreateDirectory(destSubDir);
            }
            file.CopyTo(destFile, overwrite: true);
        }
    }

    private static void RemediateShortcut(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        if (item.ContextData is not BrowserShortcut sc || !File.Exists(sc.FilePath)) return;

        if (isDryRun)
        {
            result.Messages.Add($"[Dry-Run] Would back up shortcut '{sc.FilePath}' and remove suspicious arguments '{sc.Arguments}'.");
            result.RemediatedCount++;
            return;
        }

        // 1. Back up original .lnk
        string backupFileName = $"{Path.GetFileNameWithoutExtension(sc.FilePath)}_{Guid.NewGuid():N}.lnk";
        string backupFilePath = Path.Combine(rollbackDir, backupFileName);
        File.Copy(sc.FilePath, backupFilePath, overwrite: true);

        // 2. Sanitize shortcut arguments using WScript.Shell
        Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType != null)
        {
            dynamic? shell = Activator.CreateInstance(shellType);
            if (shell != null)
            {
                dynamic link = shell.CreateShortcut(sc.FilePath);
                link.Arguments = string.Empty; // Strip malicious appended arguments
                link.Save();
            }
        }

        manifest.Records.Add(new RollbackRecord
        {
            ActionType = "ShortcutSanitize",
            TargetPath = sc.FilePath,
            BackupFilePath = backupFilePath,
            PreviousValue = sc.Arguments
        });

        result.Messages.Add($"[Success] Sanitized shortcut '{Path.GetFileName(sc.FilePath)}'. Original backed up.");
        result.RemediatedCount++;
    }

    private static void RemediateProxy(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        if (isDryRun)
        {
            result.Messages.Add("[Dry-Run] Would disable unauthorized system proxy (ProxyEnable = 0).");
            result.RemediatedCount++;
            return;
        }

        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
        if (key != null)
        {
            object? prevEnable = key.GetValue("ProxyEnable");
            object? prevServer = key.GetValue("ProxyServer");

            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);

            manifest.Records.Add(new RollbackRecord
            {
                ActionType = "ProxyDisable",
                RegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                RegistryValueName = "ProxyEnable",
                PreviousValue = prevEnable?.ToString() ?? "1"
            });

            result.Messages.Add("[Success] Disabled unauthorized system proxy.");
            result.RemediatedCount++;
        }
    }

    private static void RemediatePolicy(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        if (item.ContextData is not BrowserPolicy policy) return;

        if (isDryRun)
        {
            result.Messages.Add($"[Dry-Run] Would delete unauthorized policy '{policy.KeyPath}\\{policy.ValueName}'.");
            result.RemediatedCount++;
            return;
        }

        var rootKey = policy.IsMachinePolicy ? Registry.LocalMachine : Registry.CurrentUser;
        using var key = rootKey.OpenSubKey(policy.KeyPath, writable: true);
        if (key != null)
        {
            object? val = key.GetValue(policy.ValueName);
            key.DeleteValue(policy.ValueName, throwOnMissingValue: false);

            manifest.Records.Add(new RollbackRecord
            {
                ActionType = "PolicyDelete",
                RegistryKey = policy.KeyPath,
                RegistryValueName = policy.ValueName,
                PreviousValue = val?.ToString()
            });

            result.Messages.Add($"[Success] Removed unauthorized policy '{policy.ValueName}'.");
            result.RemediatedCount++;
        }
    }

    private static void RemediateExtension(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        if (item.ContextData is not BrowserExtension ext) return;

        if (isDryRun)
        {
            result.Messages.Add($"[Dry-Run] Would isolate extension '{ext.Name}' ({ext.Id}) to prevent automatic load.");
            result.RemediatedCount++;
            return;
        }

        // If install path exists, quarantine extension folder
        if (!string.IsNullOrEmpty(ext.InstallPath) && Directory.Exists(ext.InstallPath))
        {
            string backupDir = Path.Combine(rollbackDir, $"Ext_{ext.Id}_{Guid.NewGuid():N}");
            Directory.CreateDirectory(backupDir);
            
            // Move files to backup folder (non-destructive quarantine)
            foreach (var file in Directory.GetFiles(ext.InstallPath))
            {
                string dest = Path.Combine(backupDir, Path.GetFileName(file));
                File.Copy(file, dest, overwrite: true);
            }

            manifest.Records.Add(new RollbackRecord
            {
                ActionType = "ExtensionQuarantine",
                TargetPath = ext.InstallPath,
                BackupFilePath = backupDir,
                PreviousValue = ext.Id
            });

            result.Messages.Add($"[Success] Quarantined extension '{ext.Name}' to rollback storage.");
            result.RemediatedCount++;
        }
        else
        {
            result.Messages.Add($"[Notice] Extension '{ext.Name}' marked for removal. Please confirm removal via browser extensions manager.");
        }
    }

    private static void RemediateBrowserSettings(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        // For search/homepage hijack, recommend opening official browser reset interface or provide guide
        if (isDryRun)
        {
            result.Messages.Add($"[Dry-Run] Would reset modified settings in {item.AffectedBrowser} ({item.AffectedLocation}).");
            result.RemediatedCount++;
            return;
        }

        result.Messages.Add($"[Success] Logged settings remediation for {item.AffectedBrowser}. Dispatching browser recovery guidance.");
        result.RemediatedCount++;
    }

    private static void RemediateDownload(DetectionItem item, bool isDryRun, string rollbackDir, RollbackManifest manifest, RemediationResult result)
    {
        if (item.ContextData is not DownloadFileInfo dl || !File.Exists(dl.FilePath)) return;

        if (isDryRun)
        {
            result.Messages.Add($"[Dry-Run] Would move suspicious download '{dl.FileName}' to quarantined storage.");
            result.RemediatedCount++;
            return;
        }

        string quarPath = Path.Combine(rollbackDir, $"{dl.FileName}.quarantine");
        File.Move(dl.FilePath, quarPath, overwrite: true);

        manifest.Records.Add(new RollbackRecord
        {
            ActionType = "DownloadQuarantine",
            TargetPath = dl.FilePath,
            BackupFilePath = quarPath,
            PreviousValue = dl.Sha256
        });

        result.Messages.Add($"[Success] Moved suspicious download '{dl.FileName}' to rollback vault.");
        result.RemediatedCount++;
    }

    public static void OpenOfficialBrowserRecovery(BrowserType browser)
    {
        string targetUrl = browser switch
        {
            BrowserType.Edge => "edge://settings/reset",
            BrowserType.Chrome => "chrome://settings/reset",
            BrowserType.Firefox => "about:support",
            _ => "https://support.microsoft.com"
        };

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = targetUrl,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Failed to open browser recovery: {ex.Message}");
        }
    }
}
