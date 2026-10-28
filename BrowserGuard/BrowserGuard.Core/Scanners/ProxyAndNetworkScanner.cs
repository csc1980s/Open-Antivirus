using Microsoft.Win32;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class ProxyAndNetworkScanner
{
    private static readonly HashSet<string> SensitiveDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "google.com", "www.google.com", "bing.com", "www.bing.com",
        "yahoo.com", "duckduckgo.com", "search.yahoo.com",
        "update.microsoft.com", "windowsupdate.com", "smartscreen.microsoft.com"
    };

    public (ProxyConfiguration Proxy, List<HostsEntry> Hosts) ScanNetworkSettings()
    {
        var proxy = ScanProxySettings();
        var hosts = ScanHostsFile();
        return (proxy, hosts);
    }

    public static ProxyConfiguration ScanProxySettings()
    {
        var config = new ProxyConfiguration();

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key != null)
            {
                object? enableVal = key.GetValue("ProxyEnable");
                if (enableVal is int iVal)
                {
                    config.Enabled = iVal == 1;
                }

                config.Server = key.GetValue("ProxyServer")?.ToString() ?? string.Empty;
                config.AutoConfigUrl = key.GetValue("AutoConfigURL")?.ToString() ?? string.Empty;
                config.OverrideSettings = key.GetValue("ProxyOverride")?.ToString() ?? string.Empty;
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to read proxy settings: {ex.Message}");
        }

        return config;
    }

    public static List<HostsEntry> ScanHostsFile()
    {
        var entries = new List<HostsEntry>();
        string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");

        if (!File.Exists(hostsPath)) return entries;

        try
        {
            var lines = File.ReadAllLines(hostsPath);
            foreach (var rawLine in lines)
            {
                string line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#")) continue;

                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2)
                {
                    string ip = parts[0];
                    for (int i = 1; i < parts.Length; i++)
                    {
                        string host = parts[i].Trim();
                        bool isSuspicious = SensitiveDomains.Contains(host);

                        entries.Add(new HostsEntry
                        {
                            IpAddress = ip,
                            Hostname = host,
                            IsSuspicious = isSuspicious
                        });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to parse hosts file: {ex.Message}");
        }

        return entries;
    }
}
