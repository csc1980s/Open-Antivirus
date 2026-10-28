using System.Text.Json;
using System.Text.RegularExpressions;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class FirefoxProfileScanner
{
    public List<BrowserProfile> DiscoverProfiles(string? overrideAppDataPath = null)
    {
        var profiles = new List<BrowserProfile>();
        string appData = overrideAppDataPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Mozilla", "Firefox", "Profiles");

        if (!Directory.Exists(appData))
        {
            return profiles;
        }

        foreach (var dir in Directory.GetDirectories(appData))
        {
            string dirName = Path.GetFileName(dir);
            profiles.Add(new BrowserProfile(dirName, dir, BrowserType.Firefox));
        }

        return profiles;
    }

    public (List<BrowserExtension> Extensions, BrowserSettings Settings) ScanProfile(BrowserProfile profile)
    {
        var extensions = new List<BrowserExtension>();
        var settings = new BrowserSettings
        {
            Browser = BrowserType.Firefox,
            ProfileName = profile.Name
        };

        // 1. Scan extensions.json
        string extJsonPath = Path.Combine(profile.Path, "extensions.json");
        if (File.Exists(extJsonPath))
        {
            try
            {
                using var stream = File.OpenRead(extJsonPath);
                using var doc = JsonDocument.Parse(stream);
                if (doc.RootElement.TryGetProperty("addons", out var addonsElem) &&
                    addonsElem.ValueKind == JsonValueKind.Array)
                {
                    foreach (var addon in addonsElem.EnumerateArray())
                    {
                        var ext = ParseFirefoxAddon(addon, profile);
                        if (ext != null)
                        {
                            extensions.Add(ext);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Error reading Firefox extensions.json: {ex.Message}");
            }
        }

        // 2. Scan prefs.js
        string prefsPath = Path.Combine(profile.Path, "prefs.js");
        if (File.Exists(prefsPath))
        {
            try
            {
                var lines = File.ReadAllLines(prefsPath);
                var hpRegex = new Regex(@"user_pref\(""browser\.startup\.homepage"",\s*""([^""]+)""\);");
                var seRegex = new Regex(@"user_pref\(""browser\.search\.defaultenginename"",\s*""([^""]+)""\);");

                foreach (var line in lines)
                {
                    var hpMatch = hpRegex.Match(line);
                    if (hpMatch.Success)
                    {
                        settings.HomePage = hpMatch.Groups[1].Value;
                    }

                    var seMatch = seRegex.Match(line);
                    if (seMatch.Success)
                    {
                        settings.DefaultSearchProvider = seMatch.Groups[1].Value;
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Error reading Firefox prefs.js: {ex.Message}");
            }
        }

        return (extensions, settings);
    }

    private static BrowserExtension? ParseFirefoxAddon(JsonElement addon, BrowserProfile profile)
    {
        string id = string.Empty;
        if (addon.TryGetProperty("id", out var idElem))
            id = idElem.GetString() ?? string.Empty;

        if (string.IsNullOrEmpty(id)) return null;

        string name = id;
        if (addon.TryGetProperty("defaultLocale", out var locElem) &&
            locElem.TryGetProperty("name", out var nameElem))
        {
            name = nameElem.GetString() ?? id;
        }

        string version = "1.0";
        if (addon.TryGetProperty("version", out var verElem))
            version = verElem.GetString() ?? "1.0";

        bool active = true;
        if (addon.TryGetProperty("active", out var actElem))
            active = actElem.GetBoolean();

        var perms = new List<string>();
        if (addon.TryGetProperty("userPermissions", out var upElem) &&
            upElem.TryGetProperty("permissions", out var pElem) &&
            pElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var p in pElem.EnumerateArray())
            {
                string? ps = p.GetString();
                if (!string.IsNullOrEmpty(ps)) perms.Add(ps);
            }
        }

        return new BrowserExtension
        {
            Id = id,
            Name = name,
            Version = version,
            ProfilePath = profile.Path,
            Browser = BrowserType.Firefox,
            ProfileName = profile.Name,
            IsEnabled = active,
            Permissions = perms,
            IsFromWebStore = true
        };
    }
}
