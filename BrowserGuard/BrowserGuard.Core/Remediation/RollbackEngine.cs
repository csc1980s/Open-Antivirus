using System.Text.Json;
using Microsoft.Win32;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Remediation;

public class RollbackEngine
{
    public static async Task<bool> RevertRollbackManifestAsync(string manifestPath)
    {
        if (!File.Exists(manifestPath)) return false;

        try
        {
            string json = await File.ReadAllTextAsync(manifestPath);
            var manifest = JsonSerializer.Deserialize<RollbackManifest>(json);
            if (manifest == null || manifest.IsDryRun) return false;

            foreach (var record in manifest.Records)
            {
                switch (record.ActionType)
                {
                    case "ShortcutSanitize":
                        if (!string.IsNullOrEmpty(record.BackupFilePath) && File.Exists(record.BackupFilePath))
                        {
                            File.Copy(record.BackupFilePath, record.TargetPath, overwrite: true);
                        }
                        break;

                    case "ProxyDisable":
                        if (!string.IsNullOrEmpty(record.RegistryKey))
                        {
                            using var key = Registry.CurrentUser.OpenSubKey(record.RegistryKey, writable: true);
                            if (key != null && int.TryParse(record.PreviousValue, out int prevVal))
                            {
                                key.SetValue(record.RegistryValueName ?? "ProxyEnable", prevVal, RegistryValueKind.DWord);
                            }
                        }
                        break;

                    case "DownloadQuarantine":
                        if (!string.IsNullOrEmpty(record.BackupFilePath) && File.Exists(record.BackupFilePath))
                        {
                            File.Move(record.BackupFilePath, record.TargetPath, overwrite: true);
                        }
                        break;

                    case "ExtensionQuarantine":
                        if (!string.IsNullOrEmpty(record.BackupFilePath) && Directory.Exists(record.BackupFilePath))
                        {
                            if (!Directory.Exists(record.TargetPath)) Directory.CreateDirectory(record.TargetPath);
                            foreach (var f in Directory.GetFiles(record.BackupFilePath))
                            {
                                File.Copy(f, Path.Combine(record.TargetPath, Path.GetFileName(f)), overwrite: true);
                            }
                        }
                        break;
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to revert rollback manifest: {ex.Message}");
            return false;
        }
    }
}
