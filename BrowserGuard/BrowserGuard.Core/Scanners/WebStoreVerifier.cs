using System.Net.Http;
using System.Text.Json;
using System.IO;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public record StoreVerificationResult(
    string ExtensionId,
    bool IsListedInStore,
    string? StoreUrl,
    string? OfficialName,
    DateTime CheckedAtUtc
);

public static class WebStoreVerifier
{
    private static readonly HttpClient HttpClient = new()
    {
        Timeout = TimeSpan.FromSeconds(3)
    };

    private static readonly Dictionary<string, StoreVerificationResult> MemoryCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly string CacheFile;

    static WebStoreVerifier()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string dir = Path.Combine(localAppData, "BrowserGuard");
        Directory.CreateDirectory(dir);
        CacheFile = Path.Combine(dir, "store_cache.json");
        LoadCache();
    }

    public static async Task<StoreVerificationResult> VerifyExtensionOnlineAsync(
        string extensionId,
        BrowserType browser,
        CancellationToken cancellationToken = default)
    {
        // 1. Check Cache
        if (MemoryCache.TryGetValue(extensionId, out var cached))
        {
            if (DateTime.UtcNow - cached.CheckedAtUtc < TimeSpan.FromDays(7))
            {
                return cached;
            }
        }

        // 2. Perform live verification based on browser type
        StoreVerificationResult result = browser switch
        {
            BrowserType.Firefox => await VerifyMozillaAmoAsync(extensionId, cancellationToken),
            BrowserType.Chrome or BrowserType.Edge => await VerifyChromeWebStoreAsync(extensionId, cancellationToken),
            _ => new StoreVerificationResult(extensionId, false, null, null, DateTime.UtcNow)
        };

        // 3. Update Cache
        MemoryCache[extensionId] = result;
        SaveCache();

        return result;
    }

    private static async Task<StoreVerificationResult> VerifyMozillaAmoAsync(string guid, CancellationToken ct)
    {
        string url = $"https://addons.mozilla.org/api/v5/addons/addon/{Uri.EscapeDataString(guid)}/";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.UserAgent.ParseAdd("BrowserGuard-SecurityVerifier/1.0");

            using var resp = await HttpClient.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode)
            {
                string json = await resp.Content.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(json);
                string? name = null;
                if (doc.RootElement.TryGetProperty("name", out var nameProp))
                {
                    name = nameProp.ValueKind == JsonValueKind.String 
                        ? nameProp.GetString() 
                        : nameProp.ToString();
                }

                return new StoreVerificationResult(guid, true, $"https://addons.mozilla.org/addon/{guid}", name, DateTime.UtcNow);
            }
        }
        catch
        {
            // Network unavailable or offline
        }

        return new StoreVerificationResult(guid, false, null, null, DateTime.UtcNow);
    }

    private static async Task<StoreVerificationResult> VerifyChromeWebStoreAsync(string extensionId, CancellationToken ct)
    {
        string url = $"https://chromewebstore.google.com/detail/{Uri.EscapeDataString(extensionId)}";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Head, url);
            req.Headers.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");

            using var resp = await HttpClient.SendAsync(req, ct);
            if (resp.IsSuccessStatusCode)
            {
                return new StoreVerificationResult(extensionId, true, url, null, DateTime.UtcNow);
            }
        }
        catch
        {
            // Network unavailable or offline
        }

        return new StoreVerificationResult(extensionId, false, null, null, DateTime.UtcNow);
    }

    private static void LoadCache()
    {
        try
        {
            if (File.Exists(CacheFile))
            {
                string json = File.ReadAllText(CacheFile);
                var items = JsonSerializer.Deserialize<List<StoreVerificationResult>>(json);
                if (items != null)
                {
                    foreach (var item in items)
                    {
                        MemoryCache[item.ExtensionId] = item;
                    }
                }
            }
        }
        catch { }
    }

    private static void SaveCache()
    {
        try
        {
            var options = new JsonSerializerOptions { WriteIndented = true };
            string json = JsonSerializer.Serialize(MemoryCache.Values.ToList(), options);
            File.WriteAllText(CacheFile, json);
        }
        catch { }
    }
}
