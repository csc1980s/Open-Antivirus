using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public record ExtensionIdentity(string Name, string Publisher, bool IsBuiltInComponent = false);

public static class ExtensionIdentityResolver
{
    private static readonly Dictionary<string, ExtensionIdentity> WellKnownExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        // Microsoft Edge First-Party & Sidebar Components
        ["cjneempfhkonkkbcmnfdibgobmhbagaj"] = new("Microsoft Edge Sidebar: Tools / Toolbox", "Microsoft Corporation", true),
        ["jmjflgjpcpepeafmmgdpfkogkghcpiha"] = new("Microsoft Edge Text Changes", "Microsoft Corporation", true),
        ["ofefcgjbeghpigppfmkologfjadafddi"] = new("Microsoft Edge Sidebar: Outlook", "Microsoft Corporation", true),
        ["jbkhecllgkgehgnajbocfbnbafcclhch"] = new("Microsoft Edge Sidebar: Games", "Microsoft Corporation", true),
        ["pbeehodkggfoecndfncflpfcbndjhjcb"] = new("Microsoft Edge Sidebar: Microsoft 365", "Microsoft Corporation", true),
        ["fheoggkfdfchfphgnldmfgdioimapobm"] = new("Microsoft Edge Sidebar: Copilot / Discover", "Microsoft Corporation", true),
        ["hipekbbheglhkgfepgnefkdeodapenhp"] = new("Microsoft Rewards", "Microsoft Corporation", true),
        ["ihmafllikibpmigkcoadcmckbfhibefp"] = new("Microsoft Edge Shopping Assistant", "Microsoft Corporation", true),
        ["jdiccldimpdaibmpdkjnbmckianbfold"] = new("Microsoft Edge Secure Network (VPN)", "Microsoft Corporation", true),
        ["ncbjelpjchkpbikbpkcchkhkblodoama"] = new("Microsoft Edge Bar", "Microsoft Corporation", true),
        ["gecfnmoodchdkebjjffmdcmeghkflpib"] = new("Microsoft Edge Wallet", "Microsoft Corporation", true),
        ["hfmgbegjielnmfghmoohgmplnpeehike"] = new("Microsoft Edge Drop", "Microsoft Corporation", true),

        // Google First-Party & Chrome Components
        ["ghbmnnjooekpmoecnnnilnnbdlolhkhi"] = new("Google Docs Offline", "Google LLC", true),
        ["aapbdbdomjkkjkaonfhkkikfgjllcleb"] = new("Google Translate", "Google LLC"),
        ["nmmhkkegccagdldgiimedpiccmgmieda"] = new("Chrome Web Store Payments", "Google LLC", true),
        ["apdflliaalgahigihggdiampclimdbfd"] = new("Google Cloud Print", "Google LLC", true),
        ["mfehgcgbbecipagapenallifmpfcmbfg"] = new("Chrome Media Router", "Google LLC", true),
        ["mhjfbmdgcfjbbpaeojofohoefgiehjai"] = new("Chrome PDF Viewer", "Google LLC", true),
        ["neajdppkdcdipaeigocibaecnancglco"] = new("Google Network Speech", "Google LLC", true),
        ["pjkljhegncpnkpknbcohdijeoejafffc"] = new("Chrome Component Updater", "Google LLC", true),
        ["coobgflhohgjnfdalndeailajacclhed"] = new("Google Cast", "Google LLC", true),

        // Verified Security, Privacy & Productive Utilities
        ["bojobppfploabceghnmlahpoonbcbacn"] = new("Malwarebytes Browser Guard", "Malwarebytes Inc."),
        ["ihcjicgdanjaechkgeegckofjjedodee"] = new("Malwarebytes Browser Guard", "Malwarebytes Inc."),
        ["amnbcmdbanbkjhnfoeceemmmdiepnbpp"] = new("Honey", "PayPal Honey"),
        ["bmnlcjabgnpnenekpadlanbbkooimhnj"] = new("Honey", "PayPal Honey"),
        ["nenlahapcbofgnanklpelkaejcehkggg"] = new("Capital One Shopping: Save Now", "Capital One"),
        ["efaidnbmnnnibpcajpcglclefindmkaj"] = new("Adobe Acrobat: PDF edit & convert", "Adobe Inc."),
        ["cjpalhdlnbpafiamejdnhcphjbkeiagm"] = new("uBlock Origin", "Raymond Hill (gorhill)"),
        ["epbfggnkbpjofcaeamdgldnkpgajbaal"] = new("Privacy Badger", "Electronic Frontier Foundation (EFF)"),
        ["gighmmpiobklfepjocnamgkkbiglidom"] = new("AdBlock", "AdBlock"),
        ["kbfnbcaeplbcioakkpcpgfkobkghlhen"] = new("Grammarly", "Grammarly Inc."),
        ["nngceckbapebfimnlniiiahkandclblb"] = new("Bitwarden Password Manager", "Bitwarden Inc."),
        ["aeblfdkhhhdcdjpifhhbdiojplfjncoa"] = new("1Password: Password Manager", "AgileBits"),
        ["hdokiejnpimakedhajhdlcegeplioahd"] = new("LastPass: Free Password Manager", "LastPass"),
        ["hmjkmjkepdijhoojdojkdfohbdgmmhki"] = new("Cisco Webex Extension", "Cisco Systems, Inc."),
        ["homdnhjmmfaeciemcikgliokaphffdgg"] = new("Rewards by Warner Music", "Warner Music Group"),
        ["fmebanjjkaohcmifehogijfgcoieefnp"] = new("Myibidder Auction Bid Sniper for eBay", "Myibidder.com"),

        // Verified Web3 & Cryptocurrency Wallets
        ["nkbihfbeogaeaoehlefnkodbefgpgknn"] = new("MetaMask", "ConsenSys Software Inc."),
        ["hnfanknocfeofbddgcijnmhnfnkdnaad"] = new("Coinbase Wallet extension", "Coinbase, Inc."),
        ["dmkamcknogkgcdfhhbddcghachkejeap"] = new("Keplr", "Chainapsis"),
        ["mopnmbcafieddcagagdcbnhejhlodfdd"] = new("polkadot{.js} extension", "Parity Technologies / Polkadot")
    };

    public static (string Name, string Publisher, bool IsBuiltIn) Resolve(
        string extId,
        string rawName,
        string? profilePath,
        string? installPath,
        BrowserType browser)
    {
        // 1. Direct match against known verified registry
        if (WellKnownExtensions.TryGetValue(extId, out var known))
        {
            return (known.Name, known.Publisher, known.IsBuiltInComponent);
        }

        string cleanName = rawName?.Trim() ?? string.Empty;
        string publisher = string.Empty;

        // 2. Resolve localized string if name contains __MSG_...__
        if (cleanName.StartsWith("__MSG_", StringComparison.OrdinalIgnoreCase))
        {
            string resolvedFromLocale = TryResolveFromLocale(extId, cleanName, profilePath, installPath);
            if (!string.IsNullOrEmpty(resolvedFromLocale))
            {
                cleanName = resolvedFromLocale;
            }
        }

        // 3. Inspect disk manifest.json for author/developer or real name if still empty or equal to ID
        if (string.IsNullOrEmpty(cleanName) || cleanName.Equals(extId, StringComparison.OrdinalIgnoreCase) || cleanName.StartsWith("__MSG_"))
        {
            var diskInfo = TryReadFromDiskManifest(extId, profilePath, installPath);
            if (diskInfo.HasValue)
            {
                if (!string.IsNullOrEmpty(diskInfo.Value.Name)) cleanName = diskInfo.Value.Name;
                if (!string.IsNullOrEmpty(diskInfo.Value.Publisher)) publisher = diskInfo.Value.Publisher;
            }
        }

        // 4. Handle remaining 32-character hash strings
        if (string.IsNullOrEmpty(cleanName) || cleanName.Equals(extId, StringComparison.OrdinalIgnoreCase) || cleanName.StartsWith("__MSG_"))
        {
            if (IsChromiumHash(extId))
            {
                if (browser == BrowserType.Edge)
                {
                    cleanName = $"Edge Internal Component ({extId[..8]}...)";
                    publisher = "Microsoft (Internal)";
                }
                else
                {
                    cleanName = $"Unidentified Extension ({extId[..8]}...)";
                    publisher = "Unverified Developer";
                }
            }
            else
            {
                cleanName = extId;
            }
        }

        if (string.IsNullOrEmpty(publisher))
        {
            publisher = browser switch
            {
                BrowserType.Edge when cleanName.Contains("Edge", StringComparison.OrdinalIgnoreCase) => "Microsoft Corporation",
                BrowserType.Chrome when cleanName.Contains("Google", StringComparison.OrdinalIgnoreCase) => "Google LLC",
                _ => "Third-Party Developer"
            };
        }

        return (cleanName, publisher, false);
    }

    private static bool IsChromiumHash(string s)
    {
        return !string.IsNullOrEmpty(s) && s.Length == 32 && Regex.IsMatch(s, "^[a-p]{32}$", RegexOptions.IgnoreCase);
    }

    private static string TryResolveFromLocale(string extId, string msgKey, string? profilePath, string? installPath)
    {
        // Strip __MSG_ and __
        string key = msgKey.Trim();
        if (key.StartsWith("__MSG_", StringComparison.OrdinalIgnoreCase)) key = key[6..];
        if (key.EndsWith("__", StringComparison.OrdinalIgnoreCase)) key = key[..^2];

        // Locate locales folder
        string? extensionFolder = ResolveExtensionDir(extId, profilePath, installPath);
        if (string.IsNullOrEmpty(extensionFolder) || !Directory.Exists(extensionFolder)) return string.Empty;

        // Common locale subdirectories in priority order
        string[] candidates = { "en", "en_US", "en_GB" };

        foreach (var loc in candidates)
        {
            string messagesFile = Path.Combine(extensionFolder, "_locales", loc, "messages.json");
            if (File.Exists(messagesFile))
            {
                string? text = ReadKeyFromMessagesJson(messagesFile, key);
                if (!string.IsNullOrEmpty(text)) return text;
            }
        }

        // Fallback: check any folder inside _locales
        string localesDir = Path.Combine(extensionFolder, "_locales");
        if (Directory.Exists(localesDir))
        {
            foreach (var sub in Directory.GetDirectories(localesDir))
            {
                string messagesFile = Path.Combine(sub, "messages.json");
                if (File.Exists(messagesFile))
                {
                    string? text = ReadKeyFromMessagesJson(messagesFile, key);
                    if (!string.IsNullOrEmpty(text)) return text;
                }
            }
        }

        return string.Empty;
    }

    private static string? ReadKeyFromMessagesJson(string filePath, string key)
    {
        try
        {
            string json = File.ReadAllText(filePath);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            if (root.TryGetProperty(key, out var keyObj) && keyObj.TryGetProperty("message", out var msgElem))
            {
                return msgElem.GetString();
            }

            // Case-insensitive lookup fallback
            foreach (var prop in root.EnumerateObject())
            {
                if (prop.NameEquals(key) || prop.Name.Equals(key, StringComparison.OrdinalIgnoreCase))
                {
                    if (prop.Value.TryGetProperty("message", out var val))
                    {
                        return val.GetString();
                    }
                }
            }
        }
        catch { }

        return null;
    }

    private static (string? Name, string? Publisher)? TryReadFromDiskManifest(string extId, string? profilePath, string? installPath)
    {
        string? extensionFolder = ResolveExtensionDir(extId, profilePath, installPath);
        if (string.IsNullOrEmpty(extensionFolder) || !Directory.Exists(extensionFolder)) return null;

        string manifestPath = Path.Combine(extensionFolder, "manifest.json");
        if (!File.Exists(manifestPath)) return null;

        try
        {
            string json = File.ReadAllText(manifestPath);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string? name = null;
            string? publisher = null;

            if (root.TryGetProperty("name", out var nameElem)) name = nameElem.GetString();
            if (root.TryGetProperty("author", out var authorElem)) publisher = authorElem.GetString();
            else if (root.TryGetProperty("developer", out var devElem) && devElem.TryGetProperty("name", out var devNameElem)) publisher = devNameElem.GetString();

            return (name, publisher);
        }
        catch { }

        return null;
    }

    private static string? ResolveExtensionDir(string extId, string? profilePath, string? installPath)
    {
        if (!string.IsNullOrEmpty(installPath) && Path.IsPathRooted(installPath) && Directory.Exists(installPath))
        {
            return installPath;
        }

        if (!string.IsNullOrEmpty(profilePath))
        {
            string extDir = Path.Combine(profilePath, "Extensions", extId);
            if (Directory.Exists(extDir))
            {
                // In Chromium, Extensions/<id>/ usually contains version directories e.g. 1.0_0
                var versionDirs = Directory.GetDirectories(extDir);
                if (versionDirs.Length > 0)
                {
                    return versionDirs[^1]; // Latest version folder
                }
                return extDir;
            }
        }

        return null;
    }
}
