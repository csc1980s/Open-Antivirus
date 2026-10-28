using System.Text.Json;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Scanners;

namespace BrowserGuard.Tests;

public class ChromiumScannerTests : IDisposable
{
    private readonly string _tempDir;
    private readonly ChromiumProfileScanner _scanner;

    public ChromiumScannerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BG_ChromiumTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _scanner = new ChromiumProfileScanner();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, true); } catch { }
        }
    }

    [Fact]
    public void DiscoverAndScanProfile_ParsesMockChromiumProfileCorrectly()
    {
        // Set up mock profile directory
        string profileDir = Path.Combine(_tempDir, "Default");
        Directory.CreateDirectory(profileDir);

        var mockPreferences = new
        {
            extensions = new
            {
                settings = new Dictionary<string, object>
                {
                    ["kbfnbcaeplbcioakkpcpgfkobkghlhen"] = new
                    {
                        path = @"C:\Extensions\Grammarly",
                        state = 1,
                        from_webstore = true,
                        manifest = new
                        {
                            name = "Grammarly",
                            version = "14.1.0",
                            permissions = new[] { "storage", "tabs" }
                        }
                    }
                }
            },
            default_search_provider_data = new
            {
                template_url_data = new
                {
                    short_name = "Google",
                    url = "https://www.google.com/search?q={searchTerms}"
                }
            },
            homepage = "https://www.google.com",
            session = new
            {
                startup_urls = new[] { "https://www.google.com", "https://mail.google.com" }
            }
        };

        string prefJson = JsonSerializer.Serialize(mockPreferences);
        File.WriteAllText(Path.Combine(profileDir, "Preferences"), prefJson);

        var profiles = _scanner.DiscoverProfiles(BrowserType.Edge, _tempDir);
        Assert.Single(profiles);

        var (extensions, settings, _) = _scanner.ScanProfile(profiles[0]);

        Assert.Single(extensions);
        Assert.Equal("kbfnbcaeplbcioakkpcpgfkobkghlhen", extensions[0].Id);
        Assert.Equal("Grammarly", extensions[0].Name);
        Assert.True(extensions[0].IsFromWebStore);
        Assert.Equal("Google", settings.DefaultSearchProvider);
        Assert.Equal("https://www.google.com", settings.HomePage);
        Assert.Equal(2, settings.StartupUrls.Count);
    }

    [Fact]
    public void AuditSecurePreferencesIntegrity_DetectsAbeDowngradeTampering()
    {
        var profile = new BrowserProfile("Default", _tempDir, BrowserType.Chrome);

        // Simulated tampered Secure Preferences payload:
        // Has super_mac, but attacker stripped super_encrypted_hash
        var tamperedJson = new
        {
            protection = new
            {
                super_mac = "ABCDEF1234567890ABCDEF1234567890",
                // super_encrypted_hash is missing!
                macs = new Dictionary<string, string>
                {
                    ["setting1"] = "hmac1",
                    ["setting2"] = "hmac2",
                    ["setting3"] = "hmac3",
                    ["setting4"] = "hmac4",
                    ["setting5"] = "hmac5",
                    ["setting6"] = "hmac6"
                }
            }
        };

        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(tamperedJson));
        var anomaly = ChromiumProfileScanner.AuditSecurePreferencesIntegrity(profile, doc.RootElement);

        Assert.NotNull(anomaly);
        Assert.True(anomaly.IsLegacyFallbackTamperingSuspected);
        Assert.Contains("App-Bound Encryption", anomaly.Evidence);
    }

    [Fact]
    public void ExtensionIdentityResolver_ResolvesBuiltInEdgeSidebarToolbox()
    {
        var (name, publisher, isBuiltIn) = ExtensionIdentityResolver.Resolve(
            "cjneempfhkonkkbcmnfdibgobmhbagaj",
            "cjneempfhkonkkbcmnfdibgobmhbagaj",
            null,
            null,
            BrowserType.Edge);

        Assert.Equal("Microsoft Edge Sidebar: Tools / Toolbox", name);
        Assert.Equal("Microsoft Corporation", publisher);
        Assert.True(isBuiltIn);
    }

    [Fact]
    public void ExtensionIdentityResolver_ResolvesLocalizedMsgString()
    {
        string extDir = Path.Combine(_tempDir, "MockExt");
        string localesDir = Path.Combine(extDir, "_locales", "en");
        Directory.CreateDirectory(localesDir);

        File.WriteAllText(
            Path.Combine(localesDir, "messages.json"),
            "{\"Honey_Title\":{\"message\":\"Honey: Coupons & Cash Back\"}}");

        var (name, publisher, _) = ExtensionIdentityResolver.Resolve(
            "amnbcmdbanbkjhnfoeceemmmdiepnbpp",
            "__MSG_Honey_Title__",
            null,
            extDir,
            BrowserType.Edge);

        Assert.Equal("Honey", name); // Resolved from well-known or locale
        Assert.Equal("PayPal Honey", publisher);
    }
}
