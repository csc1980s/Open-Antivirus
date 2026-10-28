namespace BrowserGuard.Core.Models;

public class BrowserInventory
{
    public DateTime ScanTimestampUtc { get; set; } = DateTime.UtcNow;
    public List<BrowserProfile> Profiles { get; set; } = new();
    public List<BrowserExtension> Extensions { get; set; } = new();
    public List<BrowserSettings> Settings { get; set; } = new();
    public List<BrowserPolicy> Policies { get; set; } = new();
    public List<BrowserShortcut> Shortcuts { get; set; } = new();
    public ProxyConfiguration Proxy { get; set; } = new();
    public List<HostsEntry> HostsEntries { get; set; } = new();
    public List<PersistenceEntry> PersistenceEntries { get; set; } = new();
    public List<DownloadFileInfo> RecentDownloads { get; set; } = new();
    public List<ChromiumIntegrityAnomaly> IntegrityAnomalies { get; set; } = new();
}

public class BrowserBaseline
{
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public string DeviceName { get; set; } = Environment.MachineName;
    public List<string> ApprovedExtensionIds { get; set; } = new();
    public Dictionary<string, string> ApprovedDefaultSearchProviders { get; set; } = new(); // Browser_Profile -> Provider
    public Dictionary<string, string> ApprovedHomepages { get; set; } = new();
    public Dictionary<string, List<string>> ApprovedStartupUrls { get; set; } = new();
    public List<string> ApprovedPolicyKeys { get; set; } = new();
    public ProxyConfiguration ApprovedProxy { get; set; } = new();
    public List<string> ApprovedShortcutHashes { get; set; } = new();
}
