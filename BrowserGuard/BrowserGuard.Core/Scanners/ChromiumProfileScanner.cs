using System.Text.Json;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class ChromiumProfileScanner
{
    public List<BrowserProfile> DiscoverProfiles(BrowserType browser, string? overrideUserDataPath = null)
    {
        var profiles = new List<BrowserProfile>();
        string userDataPath = overrideUserDataPath ?? GetDefaultUserDataPath(browser);

        if (!Directory.Exists(userDataPath))
        {
            return profiles;
        }

        // Check Default profile
        string defaultPath = Path.Combine(userDataPath, "Default");
        if (Directory.Exists(defaultPath))
        {
            profiles.Add(new BrowserProfile("Default", defaultPath, browser));
        }

        // Check Profile 1, Profile 2, etc.
        foreach (var dir in Directory.GetDirectories(userDataPath, "Profile *"))
        {
            string profileName = Path.GetFileName(dir);
            profiles.Add(new BrowserProfile(profileName, dir, browser));
        }

        return profiles;
    }

    public (List<BrowserExtension> Extensions, BrowserSettings Settings, ChromiumIntegrityAnomaly? Anomaly) ScanProfile(BrowserProfile profile)
    {
        var extensions = new List<BrowserExtension>();
        var settings = new BrowserSettings
        {
            Browser = profile.Browser,
            ProfileName = profile.Name
        };
        ChromiumIntegrityAnomaly? anomaly = null;

        string prefPath = Path.Combine(profile.Path, "Preferences");
        string securePrefPath = Path.Combine(profile.Path, "Secure Preferences");

        // Parse Preferences (or Secure Preferences)
        string fileToRead = File.Exists(securePrefPath) ? securePrefPath : prefPath;
        if (!File.Exists(fileToRead))
        {
            return (extensions, settings, null);
        }

        try
        {
            using var stream = File.OpenRead(fileToRead);
            using var doc = JsonDocument.Parse(stream);
            var root = doc.RootElement;

            // Audit Secure Preferences Cryptographic Integrity (SUPERSTOMP / SilentChrome / ABE downgrade)
            anomaly = AuditSecurePreferencesIntegrity(profile, root);

            // 1. Extensions
            if (root.TryGetProperty("extensions", out var extObj) &&
                extObj.TryGetProperty("settings", out var extSettingsObj))
            {
                foreach (var prop in extSettingsObj.EnumerateObject())
                {
                    string extId = prop.Name;
                    var item = prop.Value;

                    // Filter out internal components if needed
                    var ext = ParseChromiumExtension(extId, item, profile);
                    if (ext != null)
                    {
                        extensions.Add(ext);
                    }
                }
            }

            // 2. Default Search Provider
            if (root.TryGetProperty("default_search_provider_data", out var dspObj) &&
                dspObj.TryGetProperty("template_url_data", out var turlObj))
            {
                if (turlObj.TryGetProperty("short_name", out var shortName))
                    settings.DefaultSearchProvider = shortName.GetString() ?? string.Empty;
                if (turlObj.TryGetProperty("url", out var searchUrl))
                    settings.SearchUrl = searchUrl.GetString() ?? string.Empty;
            }

            // 3. Homepage
            if (root.TryGetProperty("homepage", out var homeProp))
            {
                settings.HomePage = homeProp.GetString() ?? string.Empty;
            }

            // 4. Startup URLs
            if (root.TryGetProperty("session", out var sessionObj) &&
                sessionObj.TryGetProperty("startup_urls", out var startupUrlsObj))
            {
                foreach (var urlElem in startupUrlsObj.EnumerateArray())
                {
                    string? url = urlElem.GetString();
                    if (!string.IsNullOrWhiteSpace(url))
                    {
                        settings.StartupUrls.Add(url);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error scanning Chromium profile {profile.Path}: {ex.Message}");
        }

        return (extensions, settings, anomaly);
    }

    public static ChromiumIntegrityAnomaly? AuditSecurePreferencesIntegrity(BrowserProfile profile, JsonElement root)
    {
        if (!root.TryGetProperty("protection", out var protObj))
        {
            return null;
        }

        bool hasSuperMac = protObj.TryGetProperty("super_mac", out var smElem) && !string.IsNullOrWhiteSpace(smElem.GetString());
        bool hasSuperEncryptedHash = protObj.TryGetProperty("super_encrypted_hash", out var sehElem) && !string.IsNullOrWhiteSpace(sehElem.GetString());
        bool hasMacs = protObj.TryGetProperty("macs", out var macsElem) && macsElem.ValueKind == JsonValueKind.Object;

        var evidence = new List<string>();

        if (hasSuperMac && !hasSuperEncryptedHash)
        {
            evidence.Add("App-Bound Encryption (ABE) Downgrade: 'super_mac' is present, but 'super_encrypted_hash' is missing (indicates potential SUPERSTOMP/SilentChrome fallback bypass).");
        }

        if (hasMacs)
        {
            int macCount = 0;
            foreach (var _ in macsElem.EnumerateObject()) macCount++;

            if (macCount > 5 && !hasSuperEncryptedHash)
            {
                evidence.Add($"Detected {macCount} legacy HMAC signatures under 'protection.macs' without modern encrypted hash envelope.");
            }
        }

        if (evidence.Count > 0)
        {
            return new ChromiumIntegrityAnomaly
            {
                ProfilePath = profile.Path,
                ProfileName = profile.Name,
                Browser = profile.Browser,
                HasSuperMac = hasSuperMac,
                HasSuperEncryptedHash = hasSuperEncryptedHash,
                IsLegacyFallbackTamperingSuspected = true,
                Evidence = string.Join("\n", evidence)
            };
        }

        return null;
    }

    private static BrowserExtension? ParseChromiumExtension(string extId, JsonElement item, BrowserProfile profile)
    {
        // Ignore internal/built-in component extensions with reserved IDs if desirable
        string name = extId;
        string version = "1.0";
        string installPath = string.Empty;
        var permissions = new List<string>();
        bool isEnabled = true;
        bool fromWebStore = true;

        if (item.TryGetProperty("path", out var pathElem))
        {
            installPath = pathElem.GetString() ?? string.Empty;
        }

        if (item.TryGetProperty("state", out var stateElem) && stateElem.GetInt32() == 0)
        {
            isEnabled = false;
        }

        if (item.TryGetProperty("from_webstore", out var fwsElem))
        {
            fromWebStore = fwsElem.GetBoolean();
        }

        if (item.TryGetProperty("manifest", out var manifestObj))
        {
            if (manifestObj.TryGetProperty("name", out var nameElem))
                name = nameElem.GetString() ?? extId;
            if (manifestObj.TryGetProperty("version", out var verElem))
                version = verElem.GetString() ?? "1.0";

            if (manifestObj.TryGetProperty("permissions", out var permElem) && permElem.ValueKind == JsonValueKind.Array)
            {
                foreach (var p in permElem.EnumerateArray())
                {
                    string? permStr = p.GetString();
                    if (!string.IsNullOrEmpty(permStr)) permissions.Add(permStr);
                }
            }
        }

        var (resolvedName, publisher, isBuiltIn) = ExtensionIdentityResolver.Resolve(extId, name, profile.Path, installPath, profile.Browser);

        return new BrowserExtension
        {
            Id = extId,
            Name = resolvedName,
            Publisher = publisher,
            Version = version,
            InstallPath = installPath,
            ProfilePath = profile.Path,
            Browser = profile.Browser,
            ProfileName = profile.Name,
            Permissions = permissions,
            IsEnabled = isEnabled,
            IsFromWebStore = fromWebStore || isBuiltIn,
            RiskReason = isBuiltIn ? string.Empty : (fromWebStore ? string.Empty : "Sideloaded / Not installed from official Web Store")
        };
    }

    public static string GetDefaultUserDataPath(BrowserType browser)
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return browser switch
        {
            BrowserType.Edge => Path.Combine(localAppData, "Microsoft", "Edge", "User Data"),
            BrowserType.Chrome => Path.Combine(localAppData, "Google", "Chrome", "User Data"),
            _ => string.Empty
        };
    }
}
