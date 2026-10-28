using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class InventoryEngine
{
    private readonly ChromiumProfileScanner _chromiumScanner;
    private readonly FirefoxProfileScanner _firefoxScanner;
    private readonly PolicyScanner _policyScanner;
    private readonly ShortcutScanner _shortcutScanner;
    private readonly ProxyAndNetworkScanner _proxyScanner;
    private readonly PersistenceScanner _persistenceScanner;
    private readonly DownloadSecurityScanner _downloadScanner;

    public InventoryEngine()
    {
        _chromiumScanner = new ChromiumProfileScanner();
        _firefoxScanner = new FirefoxProfileScanner();
        _policyScanner = new PolicyScanner();
        _shortcutScanner = new ShortcutScanner();
        _proxyScanner = new ProxyAndNetworkScanner();
        _persistenceScanner = new PersistenceScanner();
        _downloadScanner = new DownloadSecurityScanner();
    }

    public async Task<BrowserInventory> CollectInventoryAsync(string? downloadsFolderOverride = null)
    {
        return await Task.Run(() =>
        {
            var inventory = new BrowserInventory
            {
                ScanTimestampUtc = DateTime.UtcNow
            };

            // 1. Edge Profiles
            var edgeProfiles = _chromiumScanner.DiscoverProfiles(BrowserType.Edge);
            inventory.Profiles.AddRange(edgeProfiles);
            foreach (var profile in edgeProfiles)
            {
                var (exts, settings, anomaly) = _chromiumScanner.ScanProfile(profile);
                inventory.Extensions.AddRange(exts);
                inventory.Settings.Add(settings);
                if (anomaly != null) inventory.IntegrityAnomalies.Add(anomaly);
            }

            // 2. Chrome Profiles
            var chromeProfiles = _chromiumScanner.DiscoverProfiles(BrowserType.Chrome);
            inventory.Profiles.AddRange(chromeProfiles);
            foreach (var profile in chromeProfiles)
            {
                var (exts, settings, anomaly) = _chromiumScanner.ScanProfile(profile);
                inventory.Extensions.AddRange(exts);
                inventory.Settings.Add(settings);
                if (anomaly != null) inventory.IntegrityAnomalies.Add(anomaly);
            }

            // 3. Firefox Profiles
            var firefoxProfiles = _firefoxScanner.DiscoverProfiles();
            inventory.Profiles.AddRange(firefoxProfiles);
            foreach (var profile in firefoxProfiles)
            {
                var (exts, settings) = _firefoxScanner.ScanProfile(profile);
                inventory.Extensions.AddRange(exts);
                inventory.Settings.Add(settings);
            }

            // 4. Browser Policies
            inventory.Policies.AddRange(_policyScanner.ScanPolicies());

            // 5. Browser Shortcuts
            inventory.Shortcuts.AddRange(_shortcutScanner.ScanShortcuts());

            // 6. Network & Hosts Settings
            var (proxy, hosts) = _proxyScanner.ScanNetworkSettings();
            inventory.Proxy = proxy;
            inventory.HostsEntries.AddRange(hosts);

            // 7. Persistence Entries
            inventory.PersistenceEntries.AddRange(_persistenceScanner.ScanPersistence());

            // 8. Recent Downloads
            inventory.RecentDownloads.AddRange(_downloadScanner.ScanDownloads(downloadsFolderOverride));

            return inventory;
        });
    }
}
