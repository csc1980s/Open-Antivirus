using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Baseline;

public class BaselineManager
{
    private readonly AppConfig _config;

    public BaselineManager(AppConfig config)
    {
        _config = config;
    }

    public bool BaselineExists() => File.Exists(_config.BaselineFilePath);

    public async Task<BrowserBaseline?> LoadBaselineAsync()
    {
        if (!BaselineExists()) return null;

        try
        {
            string json = await File.ReadAllTextAsync(_config.BaselineFilePath);
            return JsonSerializer.Deserialize<BrowserBaseline>(json);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error loading baseline: {ex.Message}");
            return null;
        }
    }

    public async Task<BrowserBaseline> CaptureAndSaveBaselineAsync(BrowserInventory inventory)
    {
        var baseline = new BrowserBaseline
        {
            CreatedAtUtc = DateTime.UtcNow,
            DeviceName = Environment.MachineName,
            ApprovedProxy = inventory.Proxy
        };

        // 1. Extensions
        foreach (var ext in inventory.Extensions)
        {
            if (!baseline.ApprovedExtensionIds.Contains(ext.Id, StringComparer.OrdinalIgnoreCase))
            {
                baseline.ApprovedExtensionIds.Add(ext.Id);
            }
        }

        // 2. Settings per profile
        foreach (var s in inventory.Settings)
        {
            string key = $"{s.Browser}_{s.ProfileName}";
            if (!string.IsNullOrEmpty(s.DefaultSearchProvider))
            {
                baseline.ApprovedDefaultSearchProviders[key] = s.DefaultSearchProvider;
            }
            if (!string.IsNullOrEmpty(s.HomePage))
            {
                baseline.ApprovedHomepages[key] = s.HomePage;
            }
            if (s.StartupUrls.Count > 0)
            {
                baseline.ApprovedStartupUrls[key] = new List<string>(s.StartupUrls);
            }
        }

        // 3. Policies
        foreach (var p in inventory.Policies)
        {
            string pKey = $"{p.KeyPath}\\{p.ValueName}";
            if (!baseline.ApprovedPolicyKeys.Contains(pKey, StringComparer.OrdinalIgnoreCase))
            {
                baseline.ApprovedPolicyKeys.Add(pKey);
            }
        }

        // 4. Shortcuts
        foreach (var sc in inventory.Shortcuts)
        {
            string hash = ComputeShortcutHash(sc);
            baseline.ApprovedShortcutHashes.Add(hash);
        }

        // Save to file
        string dir = Path.GetDirectoryName(_config.BaselineFilePath)!;
        if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);

        var options = new JsonSerializerOptions { WriteIndented = true };
        string json = JsonSerializer.Serialize(baseline, options);
        await File.WriteAllTextAsync(_config.BaselineFilePath, json);

        return baseline;
    }

    public List<DetectionItem> EvaluateInventoryAgainstBaseline(BrowserInventory inventory, BrowserBaseline? baseline)
    {
        var detections = new List<DetectionItem>();

        // 1. Evaluate Extensions (Allowlist-Based)
        foreach (var ext in inventory.Extensions)
        {
            bool isApproved = baseline != null && baseline.ApprovedExtensionIds.Contains(ext.Id, StringComparer.OrdinalIgnoreCase);
            bool isCustomAllowlisted = _config.CustomAllowlistedExtensions.Contains(ext.Id, StringComparer.OrdinalIgnoreCase);

            if (!isApproved && !isCustomAllowlisted)
            {
                detections.Add(new DetectionItem
                {
                    Title = $"Unapproved Extension: {ext.Name}",
                    Description = !string.IsNullOrEmpty(ext.Publisher)
                        ? $"Extension '{ext.Name}' by '{ext.Publisher}' (ID: {ext.Id}) is not in approved baseline."
                        : $"Extension '{ext.Name}' (ID: {ext.Id}) is not in approved baseline.",
                    Category = DetectionCategory.UnapprovedExtension,
                    Severity = ext.IsFromWebStore ? DetectionSeverity.Medium : DetectionSeverity.High,
                    AffectedBrowser = ext.Browser,
                    AffectedLocation = $"{ext.ProfileName} Extensions",
                    Evidence = $"Extension ID: {ext.Id}\nPublisher: {(!string.IsNullOrEmpty(ext.Publisher) ? ext.Publisher : "Unknown")}\nVersion: {ext.Version}\nPermissions: {string.Join(", ", ext.Permissions)}\nWebStore: {ext.IsFromWebStore}",
                    RecommendedAction = "Verify publisher identity, approve into baseline, or remove from browser profile.",
                    RollbackMethod = "Re-enable extension or restore to allowlist.",
                    ContextData = ext
                });
            }
        }

        // 2. Evaluate Search Engines & Homepages
        if (baseline != null)
        {
            foreach (var s in inventory.Settings)
            {
                string key = $"{s.Browser}_{s.ProfileName}";

                // Search engine change
                if (baseline.ApprovedDefaultSearchProviders.TryGetValue(key, out var approvedSearch) &&
                    !string.IsNullOrEmpty(s.DefaultSearchProvider) &&
                    !string.Equals(s.DefaultSearchProvider, approvedSearch, StringComparison.OrdinalIgnoreCase))
                {
                    detections.Add(new DetectionItem
                    {
                        Title = $"Search Engine Modified: {s.Browser} ({s.ProfileName})",
                        Description = $"Search provider changed from approved '{approvedSearch}' to '{s.DefaultSearchProvider}'.",
                        Category = DetectionCategory.SearchEngineHijack,
                        Severity = DetectionSeverity.High,
                        AffectedBrowser = s.Browser,
                        AffectedLocation = $"{s.ProfileName} Preferences",
                        Evidence = $"Current Search: {s.DefaultSearchProvider} (URL: {s.SearchUrl})\nBaseline Approved: {approvedSearch}",
                        RecommendedAction = $"Restore approved search provider to '{approvedSearch}'.",
                        RollbackMethod = "Revert to modified provider.",
                        ContextData = s
                    });
                }

                // Homepage change
                if (baseline.ApprovedHomepages.TryGetValue(key, out var approvedHome) &&
                    !string.IsNullOrEmpty(s.HomePage) &&
                    !string.Equals(s.HomePage, approvedHome, StringComparison.OrdinalIgnoreCase))
                {
                    detections.Add(new DetectionItem
                    {
                        Title = $"Homepage Modified: {s.Browser} ({s.ProfileName})",
                        Description = $"Homepage changed from approved '{approvedHome}' to '{s.HomePage}'.",
                        Category = DetectionCategory.HomepageHijack,
                        Severity = DetectionSeverity.Medium,
                        AffectedBrowser = s.Browser,
                        AffectedLocation = $"{s.ProfileName} Preferences",
                        Evidence = $"Current Homepage: {s.HomePage}\nBaseline Approved: {approvedHome}",
                        RecommendedAction = $"Restore approved homepage to '{approvedHome}'.",
                        RollbackMethod = "Revert homepage URL.",
                        ContextData = s
                    });
                }
            }
        }

        // 3. Evaluate Shortcuts
        foreach (var sc in inventory.Shortcuts)
        {
            if (sc.IsSuspicious)
            {
                detections.Add(new DetectionItem
                {
                    Title = $"Suspicious Browser Shortcut: {Path.GetFileName(sc.FilePath)}",
                    Description = $"Shortcut has unexpected arguments or forced URL parameter: {sc.SuspiciousReason}",
                    Category = DetectionCategory.SuspiciousShortcut,
                    Severity = DetectionSeverity.High,
                    AffectedBrowser = sc.Browser,
                    AffectedLocation = sc.FilePath,
                    Evidence = $"Target: {sc.TargetPath}\nArguments: {sc.Arguments}\nReason: {sc.SuspiciousReason}",
                    RecommendedAction = "Sanitize shortcut arguments and preserve backup of original shortcut.",
                    RollbackMethod = "Restore original .lnk file from rollback manifest.",
                    ContextData = sc
                });
            }
        }

        // 4. Evaluate Browser Policies
        foreach (var p in inventory.Policies)
        {
            if (!p.IsAuthorized)
            {
                detections.Add(new DetectionItem
                {
                    Title = $"Unauthorized Browser Policy: {p.ValueName}",
                    Description = $"Suspicious registry policy key found that forces extension or browser configuration.",
                    Category = DetectionCategory.UnauthorizedPolicy,
                    Severity = DetectionSeverity.High,
                    AffectedBrowser = p.Browser,
                    AffectedLocation = $"{p.KeyPath}\\{p.ValueName}",
                    Evidence = $"Data: {p.ValueData}\nMachine Policy: {p.IsMachinePolicy}",
                    RecommendedAction = "Export policy registry key to backup and remove value.",
                    RollbackMethod = "Import backed-up .reg file.",
                    ContextData = p
                });
            }
        }

        // 5. Evaluate Proxy & Hosts
        if (inventory.Proxy.Enabled && !string.IsNullOrEmpty(inventory.Proxy.Server))
        {
            bool wasProxyApproved = baseline?.ApprovedProxy != null &&
                                    baseline.ApprovedProxy.Enabled &&
                                    string.Equals(baseline.ApprovedProxy.Server, inventory.Proxy.Server, StringComparison.OrdinalIgnoreCase);

            if (!wasProxyApproved)
            {
                detections.Add(new DetectionItem
                {
                    Title = "Suspicious Proxy Configuration Active",
                    Description = $"System proxy is enabled and routing traffic through {inventory.Proxy.Server}.",
                    Category = DetectionCategory.SuspiciousProxy,
                    Severity = DetectionSeverity.High,
                    AffectedLocation = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                    Evidence = $"Proxy Server: {inventory.Proxy.Server}\nAutoConfigURL: {inventory.Proxy.AutoConfigUrl}",
                    RecommendedAction = "Disable unauthorized system proxy and restore direct connection.",
                    RollbackMethod = "Re-enable proxy with previous server settings.",
                    ContextData = inventory.Proxy
                });
            }
        }

        foreach (var host in inventory.HostsEntries)
        {
            if (host.IsSuspicious)
            {
                detections.Add(new DetectionItem
                {
                    Title = $"Suspicious Hosts Entry: {host.Hostname}",
                    Description = $"Hosts file overrides sensitive domain '{host.Hostname}' to '{host.IpAddress}'.",
                    Category = DetectionCategory.HostsFileTamper,
                    Severity = DetectionSeverity.Critical,
                    AffectedLocation = "C:\\Windows\\System32\\drivers\\etc\\hosts",
                    Evidence = $"IP: {host.IpAddress} -> Host: {host.Hostname}",
                    RecommendedAction = "Remove unauthorized hosts file entry after creating hosts backup.",
                    RollbackMethod = "Restore original hosts file from rollback directory.",
                    ContextData = host
                });
            }
        }

        // 6. Evaluate Suspicious Downloads
        foreach (var dl in inventory.RecentDownloads)
        {
            if (dl.IsSuspicious)
            {
                detections.Add(new DetectionItem
                {
                    Title = $"Suspicious Downloaded Installer: {dl.FileName}",
                    Description = dl.RiskReason,
                    Category = DetectionCategory.SuspiciousDownload,
                    Severity = DetectionSeverity.Medium,
                    AffectedLocation = dl.FilePath,
                    Evidence = $"SHA-256: {dl.Sha256}\nZoneId: {dl.ZoneId} (Internet)\nHost URL: {dl.HostUrl}\nReferrer: {dl.ReferrerUrl}",
                    RecommendedAction = "Quarantine downloaded executable or inspect with Microsoft Defender.",
                    RollbackMethod = "Restore file from quarantine.",
                    ContextData = dl
                });
            }
        }

        // 7. Evaluate Chromium Cryptographic Integrity (SUPERSTOMP / SilentChrome / ABE downgrade)
        foreach (var anomaly in inventory.IntegrityAnomalies)
        {
            detections.Add(new DetectionItem
            {
                Title = $"Chromium Security Bypass: {anomaly.Browser} ({anomaly.ProfileName})",
                Description = "Detected potential App-Bound Encryption (ABE) downgrade or Secure Preferences tampering (SilentChrome/SUPERSTOMP technique).",
                Category = DetectionCategory.ChromiumIntegrityTamper,
                Severity = DetectionSeverity.Critical,
                AffectedBrowser = anomaly.Browser,
                AffectedLocation = Path.Combine(anomaly.ProfilePath, "Secure Preferences"),
                Evidence = anomaly.Evidence,
                RecommendedAction = "Reset browser preferences or restore to approved baseline to enforce App-Bound Encryption.",
                RollbackMethod = "Revert preferences file backup.",
                ContextData = anomaly
            });
        }

        return detections;
    }

    private static string ComputeShortcutHash(BrowserShortcut sc)
    {
        string raw = $"{sc.FilePath}|{sc.TargetPath}|{sc.Arguments}";
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
