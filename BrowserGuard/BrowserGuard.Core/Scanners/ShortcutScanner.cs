using System.Runtime.InteropServices;
using System.Text;
using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public class ShortcutScanner
{
    public List<BrowserShortcut> ScanShortcuts()
    {
        var shortcuts = new List<BrowserShortcut>();
        var searchDirectories = GetShortcutDirectories();

        foreach (var dir in searchDirectories)
        {
            if (!Directory.Exists(dir)) continue;

            try
            {
                var lnkFiles = Directory.GetFiles(dir, "*.lnk", SearchOption.AllDirectories);
                foreach (var lnk in lnkFiles)
                {
                    var shortcut = InspectShortcut(lnk);
                    if (shortcut != null)
                    {
                        shortcuts.Add(shortcut);
                    }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Error scanning shortcuts in {dir}: {ex.Message}");
            }
        }

        return shortcuts;
    }

    public static BrowserShortcut? InspectShortcut(string lnkPath)
    {
        try
        {
            string targetPath = string.Empty;
            string arguments = string.Empty;

            // Resolve using COM IShellLinkW
            bool resolved = ResolveShellLink(lnkPath, out targetPath, out arguments);

            if (!resolved)
            {
                // Fallback to WScript.Shell
                Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType != null)
                {
                    dynamic? shell = Activator.CreateInstance(shellType);
                    if (shell != null)
                    {
                        dynamic shortcut = shell.CreateShortcut(lnkPath);
                        targetPath = (string)shortcut.TargetPath;
                        arguments = (string)shortcut.Arguments;
                        resolved = true;
                    }
                }
            }

            if (!resolved || string.IsNullOrEmpty(targetPath)) return null;

            string targetFile = Path.GetFileName(targetPath).ToLowerInvariant();
            BrowserType? browserType = targetFile switch
            {
                "msedge.exe" => BrowserType.Edge,
                "chrome.exe" => BrowserType.Chrome,
                "firefox.exe" => BrowserType.Firefox,
                _ => null
            };

            if (!browserType.HasValue) return null;

            // Evaluate suspicious arguments
            bool isSuspicious = false;
            string reason = string.Empty;

            if (!string.IsNullOrWhiteSpace(arguments))
            {
                string argsLower = arguments.ToLowerInvariant();

                if (argsLower.Contains("--load-extension") || argsLower.Contains("--disable-extensions-except"))
                {
                    isSuspicious = true;
                    reason = "Forced extension injection via shortcut command line.";
                }
                else if (argsLower.Contains("--proxy-server") || argsLower.Contains("--proxy-pac-url"))
                {
                    isSuspicious = true;
                    reason = "Forced proxy redirection via shortcut arguments.";
                }
                else if (argsLower.Contains("http://") || argsLower.Contains("https://"))
                {
                    isSuspicious = true;
                    reason = "Target URL appended to shortcut arguments (homepage hijacking).";
                }
                else if (argsLower.Contains("--user-data-dir") && (argsLower.Contains("temp") || argsLower.Contains("appdata\\local\\temp")))
                {
                    isSuspicious = true;
                    reason = "Abnormal user-data-dir redirection to temporary directory.";
                }
            }

            return new BrowserShortcut
            {
                FilePath = lnkPath,
                TargetPath = targetPath,
                Arguments = arguments,
                Browser = browserType.Value,
                IsSuspicious = isSuspicious,
                SuspiciousReason = reason
            };
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Failed to parse shortcut {lnkPath}: {ex.Message}");
            return null;
        }
    }

    private static List<string> GetShortcutDirectories()
    {
        var dirs = new List<string>();

        // User Desktop
        dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.Desktop));
        // Common Desktop
        dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));
        // User Start Menu
        dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
        // Common Start Menu
        dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
        // Pinned Taskbar
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        dirs.Add(Path.Combine(appData, @"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"));

        return dirs;
    }

    #region Native IShellLink COM Interop

    private static bool ResolveShellLink(string lnkPath, out string targetPath, out string arguments)
    {
        targetPath = string.Empty;
        arguments = string.Empty;

        try
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            IPersistFile file = (IPersistFile)link;
            file.Load(lnkPath, 0);

            StringBuilder targetSb = new StringBuilder(260);
            WIN32_FIND_DATAW data = new WIN32_FIND_DATAW();
            link.GetPath(targetSb, targetSb.Capacity, ref data, 0);
            targetPath = targetSb.ToString();

            StringBuilder argsSb = new StringBuilder(1024);
            link.GetArguments(argsSb, argsSb.Capacity);
            arguments = argsSb.ToString();

            return true;
        }
        catch
        {
            return false;
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink { }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, ref WIN32_FIND_DATAW pfd, int fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, int dwReserved);
        void Resolve(IntPtr hwnd, int fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        void IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, int dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string? pszFileName, bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder ppszFileName);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_DATAW
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    #endregion
}
