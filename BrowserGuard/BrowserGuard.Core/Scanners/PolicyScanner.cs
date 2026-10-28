using Microsoft.Win32;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class PolicyScanner
{
    private static readonly (BrowserType Browser, string SubKey)[] Targets = new[]
    {
        (BrowserType.Edge, @"SOFTWARE\Policies\Microsoft\Edge"),
        (BrowserType.Chrome, @"SOFTWARE\Policies\Google\Chrome"),
        (BrowserType.Firefox, @"SOFTWARE\Policies\Mozilla\Firefox")
    };

    public List<BrowserPolicy> ScanPolicies()
    {
        var policies = new List<BrowserPolicy>();

        foreach (var (browser, subKey) in Targets)
        {
            // Scan HKLM (Machine)
            ScanRegistryTree(Registry.LocalMachine, subKey, browser, isMachine: true, policies);

            // Scan HKCU (User)
            ScanRegistryTree(Registry.CurrentUser, subKey, browser, isMachine: false, policies);
        }

        return policies;
    }

    private static void ScanRegistryTree(RegistryKey rootKey, string subKeyPath, BrowserType browser, bool isMachine, List<BrowserPolicy> policies)
    {
        try
        {
            using var key = rootKey.OpenSubKey(subKeyPath);
            if (key == null) return;

            EnumerateKeyValues(key, subKeyPath, browser, isMachine, policies);

            // Recurse subkeys (like ExtensionInstallForcelist)
            foreach (var childName in key.GetSubKeyNames())
            {
                string childPath = $@"{subKeyPath}\{childName}";
                using var childKey = key.OpenSubKey(childName);
                if (childKey != null)
                {
                    EnumerateKeyValues(childKey, childPath, browser, isMachine, policies);
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error scanning registry {subKeyPath}: {ex.Message}");
        }
    }

    private static void EnumerateKeyValues(RegistryKey key, string keyPath, BrowserType browser, bool isMachine, List<BrowserPolicy> policies)
    {
        foreach (var valName in key.GetValueNames())
        {
            object? valData = key.GetValue(valName);
            string dataStr = valData?.ToString() ?? string.Empty;

            bool isAuthorized = CheckIfAuthorizedPolicy(keyPath, valName, dataStr);

            policies.Add(new BrowserPolicy
            {
                KeyPath = keyPath,
                ValueName = string.IsNullOrEmpty(valName) ? "(Default)" : valName,
                ValueData = dataStr,
                Browser = browser,
                IsMachinePolicy = isMachine,
                IsAuthorized = isAuthorized
            });
        }
    }

    private static bool CheckIfAuthorizedPolicy(string keyPath, string valName, string dataStr)
    {
        // Highlight high-risk browser hijacking and policy override keys
        if (keyPath.Contains("ExtensionInstallForcelist", StringComparison.OrdinalIgnoreCase) ||
            keyPath.Contains("ExtensionInstallAllowlist", StringComparison.OrdinalIgnoreCase) ||
            valName.Contains("DeveloperModeEventsEnabled", StringComparison.OrdinalIgnoreCase) ||
            valName.Contains("ExtensionDeveloperModeSettings", StringComparison.OrdinalIgnoreCase) ||
            valName.Contains("DefaultSearchProvider", StringComparison.OrdinalIgnoreCase) ||
            valName.Contains("HomepageLocation", StringComparison.OrdinalIgnoreCase) ||
            valName.Contains("RestoreOnStartupURLs", StringComparison.OrdinalIgnoreCase))
        {
            // On a personal computer, unless approved in baseline, these represent potential policy hijacking
            return false;
        }

        return true;
    }
}
