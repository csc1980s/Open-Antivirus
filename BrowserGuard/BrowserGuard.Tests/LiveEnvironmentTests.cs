using Xunit.Abstractions;
using BrowserGuard.Core.Auth;
using BrowserGuard.Core.Baseline;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Reporting;
using BrowserGuard.Core.Scanners;

namespace BrowserGuard.Tests;

public class LiveEnvironmentTests
{
    private readonly ITestOutputHelper _output;

    public LiveEnvironmentTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async Task Live_InventoryEngine_ScansLocalMachineSuccessfully()
    {
        var engine = new InventoryEngine();
        var inventory = await engine.CollectInventoryAsync();

        Assert.NotNull(inventory);
        _output.WriteLine($"[Scan] Discovered {inventory.Profiles.Count} browser profile(s).");
        foreach (var p in inventory.Profiles)
        {
            _output.WriteLine($"  - Profile: {p.Browser} -> {p.Name} ({p.Path})");
        }

        _output.WriteLine($"[Scan] Discovered {inventory.Extensions.Count} installed extension(s).");
        foreach (var ext in inventory.Extensions.Take(10))
        {
            _output.WriteLine($"  - Ext: [{ext.Browser}] {ext.Name} ({ext.Id}) v{ext.Version}");
        }

        _output.WriteLine($"[Scan] Discovered {inventory.Shortcuts.Count} browser shortcut(s).");
        foreach (var sc in inventory.Shortcuts)
        {
            _output.WriteLine($"  - LNK: [{sc.Browser}] {sc.FilePath} (Suspicious: {sc.IsSuspicious})");
        }

        _output.WriteLine($"[Scan] Proxy Enabled: {inventory.Proxy.Enabled} (Server: '{inventory.Proxy.Server}')");
        _output.WriteLine($"[Scan] Hosts Entries: {inventory.HostsEntries.Count}");
        _output.WriteLine($"[Scan] Recent Downloads Analyzed: {inventory.RecentDownloads.Count}");

        Assert.NotNull(inventory.Settings);
        Assert.NotNull(inventory.Policies);
    }

    [Fact]
    public async Task Live_ReportGenerator_GeneratesSanitizedReports()
    {
        var engine = new InventoryEngine();
        var inventory = await engine.CollectInventoryAsync();

        var config = AppConfig.GetDefault();
        var baselineManager = new BaselineManager(config);
        var baseline = await baselineManager.LoadBaselineAsync();
        var detections = baselineManager.EvaluateInventoryAgainstBaseline(inventory, baseline);

        string testReportsDir = Path.Combine(Path.GetTempPath(), $"BG_LiveReports_{Guid.NewGuid():N}");
        Directory.CreateDirectory(testReportsDir);

        try
        {
            // 1. Generate JSON
            string jsonPath = await ReportGenerator.GenerateJsonReportAsync(inventory, detections, testReportsDir);
            Assert.True(File.Exists(jsonPath));
            string jsonContent = await File.ReadAllTextAsync(jsonPath);
            // Verify that sensitive user data (passwords, auth cookies, credentials) are not present
            Assert.Contains("ReportGeneratedAtUtc", jsonContent);
            Assert.DoesNotContain("UserPassword", jsonContent, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("SessionToken", jsonContent, StringComparison.OrdinalIgnoreCase);

            // 2. Generate HTML
            string htmlPath = await ReportGenerator.GenerateHtmlReportAsync(inventory, detections, testReportsDir);
            Assert.True(File.Exists(htmlPath));
            string htmlContent = await File.ReadAllTextAsync(htmlPath);
            Assert.Contains("Browser Guard Security Audit Report", htmlContent);
            _output.WriteLine($"[Report] HTML Report successfully generated at: {htmlPath}");
        }
        finally
        {
            Directory.Delete(testReportsDir, true);
        }
    }

    [Fact]
    public async Task Live_WindowsHello_QueryAvailabilityDoesNotThrow()
    {
        var authService = new WindowsHelloAuthService(AppConfig.GetDefault());
        bool available = await authService.IsWindowsHelloAvailableAsync();
        _output.WriteLine($"[Auth] Windows Hello Hardware/OS Availability: {available}");
        // Must return a boolean without throwing an exception
        Assert.True(available || !available);
    }
}
