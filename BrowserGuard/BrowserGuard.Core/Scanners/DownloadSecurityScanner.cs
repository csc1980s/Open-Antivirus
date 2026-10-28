using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Diagnostics;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class DownloadSecurityScanner
{
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".bat", ".cmd", ".vbs", ".ps1", ".scr", ".iso", ".wsf"
    };

    public List<DownloadFileInfo> ScanDownloads(string? overrideDownloadsFolder = null, int maxDaysOld = 14)
    {
        var results = new List<DownloadFileInfo>();
        string downloadsDir = overrideDownloadsFolder ?? GetDefaultDownloadsFolder();

        if (!Directory.Exists(downloadsDir)) return results;

        try
        {
            var files = Directory.GetFiles(downloadsDir);
            DateTime threshold = DateTime.UtcNow.AddDays(-maxDaysOld);

            foreach (var file in files)
            {
                string ext = Path.GetExtension(file);
                if (!ExecutableExtensions.Contains(ext)) continue;

                var fi = new FileInfo(file);
                if (fi.CreationTimeUtc < threshold && fi.LastWriteTimeUtc < threshold) continue;

                var info = InspectDownloadFile(file);
                results.Add(info);
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Failed to scan downloads folder {downloadsDir}: {ex.Message}");
        }

        return results;
    }

    public static DownloadFileInfo InspectDownloadFile(string filePath)
    {
        var info = new DownloadFileInfo
        {
            FilePath = filePath,
            FileName = Path.GetFileName(filePath),
            CreatedTimeUtc = File.GetCreationTimeUtc(filePath)
        };

        try
        {
            var fi = new FileInfo(filePath);
            info.SizeBytes = fi.Length;

            // 1. Calculate SHA256
            using var sha = SHA256.Create();
            using var stream = File.OpenRead(filePath);
            byte[] hashBytes = sha.ComputeHash(stream);
            info.Sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Error hashing {filePath}: {ex.Message}");
        }

        // 2. Read Mark-of-the-Web (:Zone.Identifier alternate data stream)
        ReadZoneIdentifier(filePath, info);

        // 3. Inspect Authenticode Digital Signature
        CheckDigitalSignature(filePath, info);

        // 4. Evaluate Suspicion
        bool isSuspicious = false;
        var reasons = new List<string>();

        if (info.ZoneId >= 3) // Internet Zone
        {
            if (!info.IsSigned)
            {
                isSuspicious = true;
                reasons.Add("Downloaded from Internet and has NO digital signature (unsigned executable).");
            }
            else if (!string.IsNullOrEmpty(info.SignerPublisher))
            {
                // Signed, note publisher
            }
        }

        info.IsSuspicious = isSuspicious;
        info.RiskReason = string.Join(" ", reasons);

        return info;
    }

    public static async Task<bool?> ScanWithMicrosoftDefenderAsync(string filePath)
    {
        // Integration with Microsoft Defender MpCmdRun.exe
        string mpCmdRunPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"Windows Defender\MpCmdRun.exe");

        if (!File.Exists(mpCmdRunPath))
        {
            return null; // Defender CLI not found at default path
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = mpCmdRunPath,
                Arguments = $"-Scan -ScanType 3 -File \"{filePath}\" -DisableRemediation",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return null;

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await proc.WaitForExitAsync(cts.Token);
            // MpCmdRun returns 0 if clean, 2 if threats detected
            return proc.ExitCode == 0;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Defender scan error: {ex.Message}");
            return null;
        }
    }

    private static void ReadZoneIdentifier(string filePath, DownloadFileInfo info)
    {
        string zonePath = filePath + ":Zone.Identifier";
        try
        {
            if (File.Exists(zonePath))
            {
                var lines = File.ReadAllLines(zonePath);
                foreach (var line in lines)
                {
                    if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase))
                    {
                        if (int.TryParse(line.Substring(7).Trim(), out int zid)) info.ZoneId = zid;
                    }
                    else if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase))
                    {
                        info.HostUrl = line.Substring(8).Trim();
                    }
                    else if (line.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase))
                    {
                        info.ReferrerUrl = line.Substring(12).Trim();
                    }
                }
            }
        }
        catch
        {
            // Non-NTFS drive or no alternate data stream present
        }
    }

    private static void CheckDigitalSignature(string filePath, DownloadFileInfo info)
    {
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
            info.IsSigned = true;
            info.SignerPublisher = cert.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch
        {
            info.IsSigned = false;
            info.SignerPublisher = string.Empty;
        }
    }

    public static string GetDefaultDownloadsFolder()
    {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    }
}
