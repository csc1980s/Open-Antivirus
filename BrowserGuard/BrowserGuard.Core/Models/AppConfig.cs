namespace BrowserGuard.Core.Models;

public class AppConfig
{
    public bool ProtectionEnabled { get; set; } = true;
    public int SessionTimeoutMinutes { get; set; } = 5;
    public bool AuditOnlyMode { get; set; } = true;
    public string DataDirectory { get; set; } = string.Empty;
    public string BaselineFilePath { get; set; } = string.Empty;
    public string RollbackDirectory { get; set; } = string.Empty;
    public string ReportsDirectory { get; set; } = string.Empty;
    public List<string> CustomAllowlistedExtensions { get; set; } = new();
    public List<string> ApprovedDownloadsHashes { get; set; } = new();

    public static AppConfig GetDefault()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string baseDir = Path.Combine(localAppData, "BrowserGuard");
        
        return new AppConfig
        {
            DataDirectory = baseDir,
            BaselineFilePath = Path.Combine(baseDir, "baseline.json"),
            RollbackDirectory = Path.Combine(baseDir, "Rollbacks"),
            ReportsDirectory = Path.Combine(baseDir, "Reports")
        };
    }
}
