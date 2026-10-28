using BrowserGuard.Core.Models;
using BrowserGuard.Core.Remediation;

namespace BrowserGuard.Tests;

public class RemediationEngineTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppConfig _config;
    private readonly RemediationEngine _remediationEngine;

    public RemediationEngineTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BG_RemedTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        _config = new AppConfig
        {
            DataDirectory = _tempDir,
            BaselineFilePath = Path.Combine(_tempDir, "baseline.json"),
            RollbackDirectory = Path.Combine(_tempDir, "Rollbacks"),
            ReportsDirectory = Path.Combine(_tempDir, "Reports")
        };

        _remediationEngine = new RemediationEngine(_config);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task ExecuteRemediation_DryRun_DoesNotModifyFiles()
    {
        string dummyFile = Path.Combine(_tempDir, "test_installer.exe");
        File.WriteAllText(dummyFile, "MZ_DUMMY_BINARY_DATA");

        var detection = new DetectionItem
        {
            Title = "Suspicious Unsigned Installer",
            Category = DetectionCategory.SuspiciousDownload,
            AffectedLocation = dummyFile,
            ContextData = new DownloadFileInfo
            {
                FilePath = dummyFile,
                FileName = "test_installer.exe",
                Sha256 = "dummy_hash"
            }
        };

        var result = await _remediationEngine.ExecuteRemediationAsync(
            new List<DetectionItem> { detection },
            isDryRun: true,
            new BrowserInventory());

        Assert.True(result.Success);
        Assert.True(result.IsDryRun);
        Assert.True(File.Exists(dummyFile), "Dry-run must not delete or move target file.");
        Assert.Null(result.RollbackManifestPath);
    }

    [Fact]
    public async Task ExecuteRemediation_QuarantinesFile_AndRollbackRevertsIt()
    {
        string dummyFile = Path.Combine(_tempDir, "adware_setup.exe");
        string originalContent = "MALICIOUS_BUNDLED_ADWARE_STUB";
        File.WriteAllText(dummyFile, originalContent);

        var detection = new DetectionItem
        {
            Title = "Suspicious Unsigned Installer",
            Category = DetectionCategory.SuspiciousDownload,
            AffectedLocation = dummyFile,
            ContextData = new DownloadFileInfo
            {
                FilePath = dummyFile,
                FileName = "adware_setup.exe",
                Sha256 = "adware_sha256"
            }
        };

        // 1. Live Remediation
        var result = await _remediationEngine.ExecuteRemediationAsync(
            new List<DetectionItem> { detection },
            isDryRun: false,
            new BrowserInventory());

        Assert.True(result.Success);
        Assert.False(result.IsDryRun);
        Assert.False(File.Exists(dummyFile), "Live remediation must quarantine the file away from original path.");
        Assert.NotNull(result.RollbackManifestPath);
        Assert.True(File.Exists(result.RollbackManifestPath));

        // 2. Revert via RollbackEngine
        bool revertSuccess = await RollbackEngine.RevertRollbackManifestAsync(result.RollbackManifestPath!);
        Assert.True(revertSuccess);
        Assert.True(File.Exists(dummyFile), "Rollback must restore original file to target path.");
        Assert.Equal(originalContent, File.ReadAllText(dummyFile));
    }

    [Fact]
    public async Task RemoveExtension_QuarantinesDirectory_AndCreatesRollback()
    {
        string profileDir = Path.Combine(_tempDir, "FakeProfile");
        string extId = "testext1234567890abcdefghijklmnop";
        string extDir = Path.Combine(profileDir, "Extensions", extId);
        Directory.CreateDirectory(extDir);

        string manifestJson = Path.Combine(extDir, "manifest.json");
        File.WriteAllText(manifestJson, "{\"name\":\"Test Malicious Adware\",\"version\":\"1.0\"}");

        string backgroundJs = Path.Combine(extDir, "background.js");
        File.WriteAllText(backgroundJs, "console.log('malicious script');");

        var extension = new BrowserExtension
        {
            Id = extId,
            Name = "Test Malicious Adware",
            Browser = BrowserType.Edge,
            ProfileName = "Default",
            ProfilePath = profileDir,
            InstallPath = extDir
        };

        var result = await _remediationEngine.RemoveExtensionAsync(extension);

        Assert.True(result.Success);
        Assert.Equal(1, result.RemediatedCount);
        Assert.False(Directory.Exists(extDir), "Extension directory must be deleted after quarantine.");
        Assert.NotNull(result.RollbackManifestPath);
        Assert.True(File.Exists(result.RollbackManifestPath));

        // Test Rollback recovery
        bool revertSuccess = await RollbackEngine.RevertRollbackManifestAsync(result.RollbackManifestPath!);
        Assert.True(revertSuccess);
        Assert.True(Directory.Exists(extDir), "Rollback must restore quarantined extension directory.");
        Assert.True(File.Exists(manifestJson));
        Assert.True(File.Exists(backgroundJs));
    }
}
