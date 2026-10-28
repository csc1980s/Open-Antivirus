using BrowserGuard.Core.Baseline;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Tests;

public class BaselineManagerTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppConfig _config;
    private readonly BaselineManager _baselineManager;

    public BaselineManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BG_Test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        _config = new AppConfig
        {
            DataDirectory = _tempDir,
            BaselineFilePath = Path.Combine(_tempDir, "baseline.json"),
            RollbackDirectory = Path.Combine(_tempDir, "Rollbacks"),
            ReportsDirectory = Path.Combine(_tempDir, "Reports")
        };

        _baselineManager = new BaselineManager(_config);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CaptureAndSaveBaseline_CreatesValidJson()
    {
        var inventory = new BrowserInventory
        {
            Extensions = new List<BrowserExtension>
            {
                new() { Id = "known_ext_1", Name = "Known Extension", Browser = BrowserType.Edge }
            },
            Settings = new List<BrowserSettings>
            {
                new()
                {
                    Browser = BrowserType.Edge,
                    ProfileName = "Default",
                    DefaultSearchProvider = "Bing",
                    HomePage = "https://www.bing.com"
                }
            }
        };

        var baseline = await _baselineManager.CaptureAndSaveBaselineAsync(inventory);

        Assert.NotNull(baseline);
        Assert.True(_baselineManager.BaselineExists());
        Assert.Contains("known_ext_1", baseline.ApprovedExtensionIds);
    }

    [Fact]
    public async Task Evaluate_DetectsUnapprovedExtension()
    {
        // 1. Establish baseline with ext 1
        var initialInventory = new BrowserInventory
        {
            Extensions = new List<BrowserExtension>
            {
                new() { Id = "approved_ext", Name = "Approved Ext", Browser = BrowserType.Chrome }
            }
        };
        var baseline = await _baselineManager.CaptureAndSaveBaselineAsync(initialInventory);

        // 2. New inventory has unknown ext 2
        var currentInventory = new BrowserInventory
        {
            Extensions = new List<BrowserExtension>
            {
                new() { Id = "approved_ext", Name = "Approved Ext", Browser = BrowserType.Chrome },
                new() { Id = "rogue_adware_ext", Name = "Coupon Blaster", Browser = BrowserType.Chrome, IsFromWebStore = false }
            }
        };

        var detections = _baselineManager.EvaluateInventoryAgainstBaseline(currentInventory, baseline);

        Assert.Single(detections);
        var detection = detections[0];
        Assert.Equal(DetectionCategory.UnapprovedExtension, detection.Category);
        Assert.Equal(DetectionSeverity.High, detection.Severity);
        Assert.Contains("Coupon Blaster", detection.Title);
    }

    [Fact]
    public async Task Evaluate_DetectsSearchEngineAndHomepageChanges()
    {
        var initialInventory = new BrowserInventory
        {
            Settings = new List<BrowserSettings>
            {
                new()
                {
                    Browser = BrowserType.Edge,
                    ProfileName = "Default",
                    DefaultSearchProvider = "Google",
                    HomePage = "https://www.google.com"
                }
            }
        };
        var baseline = await _baselineManager.CaptureAndSaveBaselineAsync(initialInventory);

        var currentInventory = new BrowserInventory
        {
            Settings = new List<BrowserSettings>
            {
                new()
                {
                    Browser = BrowserType.Edge,
                    ProfileName = "Default",
                    DefaultSearchProvider = "HijackSearch24",
                    HomePage = "https://spam-start.com"
                }
            }
        };

        var detections = _baselineManager.EvaluateInventoryAgainstBaseline(currentInventory, baseline);

        Assert.Equal(2, detections.Count);
        Assert.Contains(detections, d => d.Category == DetectionCategory.SearchEngineHijack);
        Assert.Contains(detections, d => d.Category == DetectionCategory.HomepageHijack);
    }
}
