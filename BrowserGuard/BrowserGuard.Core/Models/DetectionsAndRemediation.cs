namespace BrowserGuard.Core.Models;

public class DetectionItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public DetectionCategory Category { get; set; }
    public DetectionSeverity Severity { get; set; } = DetectionSeverity.Medium;
    public BrowserType? AffectedBrowser { get; set; }
    public string AffectedLocation { get; set; } = string.Empty;
    public string Evidence { get; set; } = string.Empty;
    public string RecommendedAction { get; set; } = string.Empty;
    public string RollbackMethod { get; set; } = string.Empty;
    public double ConfidenceScore { get; set; } = 0.9;
    public bool IsSelectedForRemediation { get; set; } = true;
    public object? ContextData { get; set; }
}

public class RollbackRecord
{
    public string ActionType { get; set; } = string.Empty;
    public string TargetPath { get; set; } = string.Empty;
    public string? BackupFilePath { get; set; }
    public string? PreviousValue { get; set; }
    public string? RegistryKey { get; set; }
    public string? RegistryValueName { get; set; }
}

public class RollbackManifest
{
    public string ManifestId { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public string Description { get; set; } = string.Empty;
    public bool IsDryRun { get; set; }
    public List<RollbackRecord> Records { get; set; } = new();
}

public class RemediationResult
{
    public bool Success { get; set; }
    public bool IsDryRun { get; set; }
    public int RemediatedCount { get; set; }
    public List<string> Messages { get; set; } = new();
    public string? RollbackManifestPath { get; set; }
}
