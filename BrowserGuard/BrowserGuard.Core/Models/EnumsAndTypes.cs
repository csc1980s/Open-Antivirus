namespace BrowserGuard.Core.Models;

public enum BrowserType
{
    Edge,
    Chrome,
    Firefox
}

public enum DetectionSeverity
{
    Low,
    Medium,
    High,
    Critical
}

public enum DetectionCategory
{
    UnapprovedExtension,
    SearchEngineHijack,
    HomepageHijack,
    StartupUrlHijack,
    SuspiciousShortcut,
    UnauthorizedPolicy,
    SuspiciousProxy,
    HostsFileTamper,
    SuspiciousDownload,
    PersistenceEntry,
    ChromiumIntegrityTamper
}

public class ChromiumIntegrityAnomaly
{
    public string ProfilePath { get; set; } = string.Empty;
    public string ProfileName { get; set; } = string.Empty;
    public BrowserType Browser { get; set; }
    public bool HasSuperMac { get; set; }
    public bool HasSuperEncryptedHash { get; set; }
    public bool IsLegacyFallbackTamperingSuspected { get; set; }
    public string Evidence { get; set; } = string.Empty;
}

public record BrowserProfile(
    string Name,
    string Path,
    BrowserType Browser
);

public class BrowserExtension
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string InstallPath { get; set; } = string.Empty;
    public string ProfilePath { get; set; } = string.Empty;
    public BrowserType Browser { get; set; }
    public string ProfileName { get; set; } = string.Empty;
    public List<string> Permissions { get; set; } = new();
    public bool IsEnabled { get; set; } = true;
    public bool IsFromWebStore { get; set; } = true;
    public bool IsAllowlisted { get; set; } = false;
    public string RiskReason { get; set; } = string.Empty;
    public DateTime? DateDetected { get; set; } = DateTime.UtcNow;
}

public class BrowserSettings
{
    public BrowserType Browser { get; set; }
    public string ProfileName { get; set; } = string.Empty;
    public string DefaultSearchProvider { get; set; } = string.Empty;
    public string SearchUrl { get; set; } = string.Empty;
    public string HomePage { get; set; } = string.Empty;
    public List<string> StartupUrls { get; set; } = new();
}

public class ProxyConfiguration
{
    public bool Enabled { get; set; }
    public string Server { get; set; } = string.Empty;
    public string AutoConfigUrl { get; set; } = string.Empty;
    public string OverrideSettings { get; set; } = string.Empty;
}

public class BrowserPolicy
{
    public string KeyPath { get; set; } = string.Empty;
    public string ValueName { get; set; } = string.Empty;
    public string ValueData { get; set; } = string.Empty;
    public BrowserType Browser { get; set; }
    public bool IsMachinePolicy { get; set; }
    public bool IsAuthorized { get; set; }
}

public class BrowserShortcut
{
    public string FilePath { get; set; } = string.Empty;
    public string TargetPath { get; set; } = string.Empty;
    public string Arguments { get; set; } = string.Empty;
    public BrowserType Browser { get; set; }
    public bool IsSuspicious { get; set; }
    public string SuspiciousReason { get; set; } = string.Empty;
}

public class HostsEntry
{
    public string IpAddress { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public bool IsSuspicious { get; set; }
}

public class PersistenceEntry
{
    public string Location { get; set; } = string.Empty;
    public string EntryName { get; set; } = string.Empty;
    public string TargetCommand { get; set; } = string.Empty;
    public bool IsSuspicious { get; set; }
    public string Reason { get; set; } = string.Empty;
}

public class DownloadFileInfo
{
    public string FilePath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public int ZoneId { get; set; }
    public string HostUrl { get; set; } = string.Empty;
    public string ReferrerUrl { get; set; } = string.Empty;
    public bool IsSigned { get; set; }
    public string SignerPublisher { get; set; } = string.Empty;
    public bool IsSuspicious { get; set; }
    public string RiskReason { get; set; } = string.Empty;
    public DateTime CreatedTimeUtc { get; set; }
}
