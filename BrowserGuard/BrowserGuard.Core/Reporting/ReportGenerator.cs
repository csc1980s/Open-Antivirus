using System.Text.Json;
using System.Text;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Reporting;

public class ReportGenerator
{
    public static async Task<string> GenerateJsonReportAsync(
        BrowserInventory inventory,
        List<DetectionItem> detections,
        string outputDirectory)
    {
        if (!Directory.Exists(outputDirectory)) Directory.CreateDirectory(outputDirectory);

        string fileName = $"BrowserGuard_Report_{DateTime.UtcNow:yyyyMMdd_HHmmss}.json";
        string filePath = Path.Combine(outputDirectory, fileName);

        var reportData = new
        {
            ReportGeneratedAtUtc = DateTime.UtcNow,
            DeviceName = Environment.MachineName,
            TotalDetections = detections.Count,
            Detections = detections.Select(d => new
            {
                d.Id,
                d.Title,
                d.Description,
                Category = d.Category.ToString(),
                Severity = d.Severity.ToString(),
                AffectedBrowser = d.AffectedBrowser?.ToString(),
                d.AffectedLocation,
                d.Evidence,
                d.RecommendedAction,
                d.RollbackMethod,
                d.ConfidenceScore
            }),
            InventorySummary = new
            {
                ProfilesCount = inventory.Profiles.Count,
                ExtensionsCount = inventory.Extensions.Count,
                ShortcutsCount = inventory.Shortcuts.Count,
                PoliciesCount = inventory.Policies.Count,
                ProxyEnabled = inventory.Proxy.Enabled,
                HostsOverridesCount = inventory.HostsEntries.Count,
                RecentDownloadsCount = inventory.RecentDownloads.Count
            }
        };

        var options = new JsonSerializerOptions { WriteIndented = true };
        string json = JsonSerializer.Serialize(reportData, options);
        await File.WriteAllTextAsync(filePath, json);

        return filePath;
    }

    public static async Task<string> GenerateHtmlReportAsync(
        BrowserInventory inventory,
        List<DetectionItem> detections,
        string outputDirectory)
    {
        if (!Directory.Exists(outputDirectory)) Directory.CreateDirectory(outputDirectory);

        string fileName = $"BrowserGuard_Report_{DateTime.UtcNow:yyyyMMdd_HHmmss}.html";
        string filePath = Path.Combine(outputDirectory, fileName);

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <title>Browser Guard Security Audit Report</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0f111a; color: #f0f3f6; margin: 0; padding: 30px; }");
        sb.AppendLine("    .container { max-width: 1000px; margin: 0 auto; }");
        sb.AppendLine("    h1 { color: #58a6ff; margin-bottom: 5px; }");
        sb.AppendLine("    .badge { display: inline-block; padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }");
        sb.AppendLine("    .badge-high { background: #da3633; color: white; }");
        sb.AppendLine("    .badge-med { background: #d29922; color: black; }");
        sb.AppendLine("    .badge-low { background: #238636; color: white; }");
        sb.AppendLine("    .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; margin-bottom: 20px; }");
        sb.AppendLine("    table { width: 100%; border-collapse: collapse; margin-top: 10px; }");
        sb.AppendLine("    th, td { text-align: left; padding: 10px; border-bottom: 1px solid #21262d; font-size: 13px; }");
        sb.AppendLine("    th { background: #21262d; color: #8b949e; }");
        sb.AppendLine("    pre { background: #0d1117; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; color: #7ee787; }");
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        sb.AppendLine("  <div class=\"container\">");
        sb.AppendLine("    <h1>🛡️ Browser Guard Security Audit Report</h1>");
        sb.AppendLine($"    <p style=\"color: #8b949e;\">Generated: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC | Host: {Environment.MachineName}</p>");
        
        // Summary Card
        sb.AppendLine("    <div class=\"card\">");
        sb.AppendLine("      <h3>Audit Summary</h3>");
        sb.AppendLine($"      <p>Total Detections / Anomalies: <strong>{detections.Count}</strong> | Installed Extensions: <strong>{inventory.Extensions.Count}</strong> | Tracked Profiles: <strong>{inventory.Profiles.Count}</strong></p>");
        sb.AppendLine("    </div>");

        // Detections
        sb.AppendLine("    <div class=\"card\">");
        sb.AppendLine("      <h3>Suspected Unwanted Browser Modifications</h3>");
        if (detections.Count == 0)
        {
            sb.AppendLine("      <p style=\"color: #7ee787;\">✅ No suspicious browser modifications or unapproved extensions detected. System matches approved baseline.</p>");
        }
        else
        {
            sb.AppendLine("      <table>");
            sb.AppendLine("        <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>Location</th><th>Action</th></tr></thead>");
            sb.AppendLine("        <tbody>");
            foreach (var d in detections)
            {
                string badgeClass = d.Severity == DetectionSeverity.High || d.Severity == DetectionSeverity.Critical ? "badge-high" : (d.Severity == DetectionSeverity.Medium ? "badge-med" : "badge-low");
                sb.AppendLine("        <tr>");
                sb.AppendLine($"          <td><span class=\"badge {badgeClass}\">{d.Severity}</span></td>");
                sb.AppendLine($"          <td><strong>{System.Net.WebUtility.HtmlEncode(d.Title)}</strong></td>");
                sb.AppendLine($"          <td>{d.Category}</td>");
                sb.AppendLine($"          <td>{System.Net.WebUtility.HtmlEncode(d.AffectedLocation)}</td>");
                sb.AppendLine($"          <td>{System.Net.WebUtility.HtmlEncode(d.RecommendedAction)}</td>");
                sb.AppendLine("        </tr>");
            }
            sb.AppendLine("        </tbody>");
            sb.AppendLine("      </table>");
        }
        sb.AppendLine("    </div>");

        // Extensions Inventory Table
        sb.AppendLine("    <div class=\"card\">");
        sb.AppendLine("      <h3>Installed Extensions Inventory</h3>");
        sb.AppendLine("      <table>");
        sb.AppendLine("        <thead><tr><th>Browser</th><th>Extension Name</th><th>Extension ID</th><th>Version</th><th>Web Store</th><th>Status</th></tr></thead>");
        sb.AppendLine("        <tbody>");
        foreach (var ext in inventory.Extensions)
        {
            sb.AppendLine("        <tr>");
            sb.AppendLine($"          <td>{ext.Browser}</td>");
            sb.AppendLine($"          <td>{System.Net.WebUtility.HtmlEncode(ext.Name)}</td>");
            sb.AppendLine($"          <td><code>{ext.Id}</code></td>");
            sb.AppendLine($"          <td>{ext.Version}</td>");
            sb.AppendLine($"          <td>{(ext.IsFromWebStore ? "Yes" : "No")}</td>");
            sb.AppendLine($"          <td>{(ext.IsEnabled ? "Enabled" : "Disabled")}</td>");
            sb.AppendLine("        </tr>");
        }
        sb.AppendLine("        </tbody>");
        sb.AppendLine("      </table>");
        sb.AppendLine("    </div>");

        sb.AppendLine("  </div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        await File.WriteAllTextAsync(filePath, sb.ToString());
        return filePath;
    }
}
