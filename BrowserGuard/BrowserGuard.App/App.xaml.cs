using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace BrowserGuard.App;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        LogCrash("App.OnStartup", new Exception("Application is launching"));

        Exit += (s, e) =>
        {
            LogCrash("App.Exit", new Exception($"Application Exit triggered with code {e.ApplicationExitCode}\nEnvironment StackTrace:\n{Environment.StackTrace}"));
        };

        DispatcherUnhandledException += (s, args) =>
        {
            LogCrash("DispatcherUnhandledException", args.Exception);
            args.Handled = true;
            MessageBox.Show($"Unexpected error occurred: {args.Exception.Message}\n\nCheck logs for details.", "Browser Guard Error", MessageBoxButton.OK, MessageBoxImage.Error);
        };
    }

    private static void LogCrash(string source, Exception? ex)
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string dir = Path.Combine(appData, "BrowserGuard");
            Directory.CreateDirectory(dir);
            string logFile = Path.Combine(dir, "startup_crash.log");
            File.AppendAllText(logFile, $"[{DateTime.UtcNow:O}] [{source}] {ex?.ToString()}\n\n");
        }
        catch { }
    }
}
