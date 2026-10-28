using Microsoft.Win32;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class PersistenceScanner
{
    public List<PersistenceEntry> ScanPersistence()
    {
        var entries = new List<PersistenceEntry>();

        // 1. HKCU Run
        ScanRegistryRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run", entries);

        // 2. HKLM Run
        ScanRegistryRunKey(Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run", entries);

        // 3. Startup Folders
        ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "User Startup", entries);
        ScanStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Common Startup", entries);

        return entries;
    }

    private static void ScanRegistryRunKey(RegistryKey rootKey, string subKeyPath, string locationTag, List<PersistenceEntry> entries)
    {
        try
        {
            using var key = rootKey.OpenSubKey(subKeyPath);
            if (key == null) return;

            foreach (var name in key.GetValueNames())
            {
                string command = key.GetValue(name)?.ToString() ?? string.Empty;
                var (isSuspicious, reason) = EvaluatePersistenceCommand(command);

                entries.Add(new PersistenceEntry
                {
                    Location = locationTag,
                    EntryName = name,
                    TargetCommand = command,
                    IsSuspicious = isSuspicious,
                    Reason = reason
                });
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to scan {locationTag}: {ex.Message}");
        }
    }

    private static void ScanStartupFolder(string folderPath, string locationTag, List<PersistenceEntry> entries)
    {
        if (!Directory.Exists(folderPath)) return;

        try
        {
            foreach (var file in Directory.GetFiles(folderPath))
            {
                string ext = Path.GetExtension(file).ToLowerInvariant();
                bool isScriptOrBatch = ext is ".bat" or ".cmd" or ".vbs" or ".ps1" or ".js";

                entries.Add(new PersistenceEntry
                {
                    Location = locationTag,
                    EntryName = Path.GetFileName(file),
                    TargetCommand = file,
                    IsSuspicious = isScriptOrBatch,
                    Reason = isScriptOrBatch ? "Executable script placed in Startup folder." : string.Empty
                });
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to scan {locationTag}: {ex.Message}");
        }
    }

    private static (bool IsSuspicious, string Reason) EvaluatePersistenceCommand(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return (false, string.Empty);

        string cmdLower = command.ToLowerInvariant();

        if (cmdLower.Contains("chrome.exe") || cmdLower.Contains("msedge.exe") || cmdLower.Contains("firefox.exe"))
        {
            if (cmdLower.Contains("http://") || cmdLower.Contains("https://"))
            {
                return (true, "Startup run command automatically opens an external URL in browser.");
            }
            if (cmdLower.Contains("--load-extension") || cmdLower.Contains("--proxy-server"))
            {
                return (true, "Startup run command launches browser with extension or proxy injection.");
            }
        }

        if (cmdLower.Contains("powershell") && (cmdLower.Contains("-enc") || cmdLower.Contains("-w hidden") || cmdLower.Contains("downloadstring")))
        {
            return (true, "Obfuscated PowerShell execution in persistence key.");
        }

        return (false, string.Empty);
    }
}
