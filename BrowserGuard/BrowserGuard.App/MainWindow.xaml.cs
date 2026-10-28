using System.IO;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using System.Diagnostics;
using System.Collections.ObjectModel;
using BrowserGuard.Core.Auth;
using BrowserGuard.Core.Baseline;
using BrowserGuard.Core.Models;
using BrowserGuard.Core.Remediation;
using BrowserGuard.Core.Reporting;
using BrowserGuard.Core.Scanners;

namespace BrowserGuard.App;

public partial class MainWindow : Window
{
    private readonly AppConfig _config;
    private readonly IAuthenticationService _authService;
    private readonly InventoryEngine _inventoryEngine;
    private readonly BaselineManager _baselineManager;
    private readonly RemediationEngine _remediationEngine;
    private readonly DispatcherTimer _sessionTimer;
    private readonly ProcessLineageMonitor _processLineageMonitor;
    private readonly DispatcherTimer _processMonitorStatsTimer;

    private BrowserInventory _currentInventory = new();
    private BrowserBaseline? _currentBaseline;
    private List<DetectionItem> _currentDetections = new();
    private ObservableCollection<ProcessAnomaly> _processAlerts = new();

    public MainWindow()
    {
        Log("MainWindow constructor started");
        InitializeComponent();
        Log("InitializeComponent finished");

        _config = AppConfig.GetDefault();
        _authService = new WindowsHelloAuthService(_config);
        _inventoryEngine = new InventoryEngine();
        _baselineManager = new BaselineManager(_config);
        _remediationEngine = new RemediationEngine(_config);
        _processLineageMonitor = new ProcessLineageMonitor();

        _sessionTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _sessionTimer.Tick += SessionTimer_Tick;
        _sessionTimer.Start();

        _processMonitorStatsTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(2)
        };
        _processMonitorStatsTimer.Tick += ProcessMonitorStatsTimer_Tick;

        GridProcessAlerts.ItemsSource = _processAlerts;

        Loaded += MainWindow_Loaded;
        Closing += (s, e) =>
        {
            Log($"MainWindow Closing. Cancel={e.Cancel}");
            _processLineageMonitor?.Dispose();
        };
        Closed += (s, e) => Log("MainWindow Closed.");
        Log("MainWindow constructor completed");
    }

    private static void Log(string message)
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string logFile = Path.Combine(appData, "BrowserGuard", "startup_crash.log");
            File.AppendAllText(logFile, $"[{DateTime.UtcNow:O}] [MainWindow] {message}\n");
        }
        catch { }
    }

    private IntPtr GetWindowHandle()
    {
        return new WindowInteropHelper(this).Handle;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            Log("MainWindow_Loaded started");
            await CheckHelloAvailabilityAsync();
            Log("CheckHelloAvailabilityAsync completed");
            await LoadBaselineStateAsync();
            Log("LoadBaselineStateAsync completed");
            await RunAuditScanAsync();
            Log("MainWindow_Loaded completed successfully");
        }
        catch (Exception ex)
        {
            Log($"MainWindow_Loaded EXCEPTION: {ex}");
            MessageBox.Show($"Startup error: {ex.Message}\n{ex.StackTrace}", "Browser Guard Startup", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task CheckHelloAvailabilityAsync()
    {
        bool helloAvail = await _authService.IsWindowsHelloAvailableAsync();
        TxtHelloStatus.Text = helloAvail
            ? "🔑 Windows Hello: Available"
            : "🔑 Windows Hello: Fallback (Cred UI)";
    }

    private void SessionTimer_Tick(object? sender, EventArgs e)
    {
        if (_authService.IsSessionActive())
        {
            var exp = _authService.GetSessionExpirationUtc();
            if (exp.HasValue)
            {
                var remaining = exp.Value - DateTime.UtcNow;
                if (remaining > TimeSpan.Zero)
                {
                    TxtSessionStatus.Text = $"🔓 Session: Unlocked ({remaining.Minutes:D2}:{remaining.Seconds:D2})";
                    TxtSessionStatus.Foreground = (System.Windows.Media.Brush)FindResource("SafeGreen");
                    return;
                }
            }
        }

        TxtSessionStatus.Text = "🔒 Session: Locked";
        TxtSessionStatus.Foreground = (System.Windows.Media.Brush)FindResource("WarningOrange");
    }

    private async Task LoadBaselineStateAsync()
    {
        _currentBaseline = await _baselineManager.LoadBaselineAsync();
        UpdateBaselineUI();
    }

    private void UpdateBaselineUI()
    {
        ListApprovedExtensions.Items.Clear();
        if (_currentBaseline != null)
        {
            foreach (var extId in _currentBaseline.ApprovedExtensionIds)
            {
                ListApprovedExtensions.Items.Add(extId);
            }
        }
    }

    private async Task RunAuditScanAsync()
    {
        TxtFooterStatus.Text = "Scanning browser profiles, extensions, policies, and downloads...";
        BtnRunAudit.IsEnabled = false;

        try
        {
            _currentInventory = await _inventoryEngine.CollectInventoryAsync();
            _currentDetections = _baselineManager.EvaluateInventoryAgainstBaseline(_currentInventory, _currentBaseline);

            // Populate Grids
            GridExtensions.ItemsSource = _currentInventory.Extensions;
            GridSettings.ItemsSource = _currentInventory.Settings;
            GridPolicies.ItemsSource = _currentInventory.Policies;
            GridShortcuts.ItemsSource = _currentInventory.Shortcuts;
            GridDownloads.ItemsSource = _currentInventory.RecentDownloads;
            GridDetections.ItemsSource = _currentDetections;
            UpdateSelectedCountUI();

            // Update Metrics
            TxtMetricDetections.Text = _currentDetections.Count.ToString();
            TxtMetricExtensions.Text = _currentInventory.Extensions.Count.ToString();
            TxtMetricProfiles.Text = _currentInventory.Profiles.Count.ToString();
            TxtMetricDownloads.Text = _currentInventory.RecentDownloads.Count.ToString();

            TxtLastScan.Text = $"Last audit scan: {DateTime.Now:yyyy-MM-dd HH:mm:ss}";

            if (_currentDetections.Count > 0)
            {
                TxtProtectionStatus.Text = $"{_currentDetections.Count} Anomaly/Modification Detected";
                TxtProtectionStatus.Foreground = (System.Windows.Media.Brush)FindResource("DangerRed");
                TxtShieldIcon.Text = "⚠️";
            }
            else
            {
                TxtProtectionStatus.Text = "System Protected (Baseline Verified)";
                TxtProtectionStatus.Foreground = (System.Windows.Media.Brush)FindResource("SafeGreen");
                TxtShieldIcon.Text = "🛡️";
            }

            TxtFooterStatus.Text = $"Audit complete: {_currentInventory.Profiles.Count} profiles, {_currentInventory.Extensions.Count} extensions evaluated.";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error running audit scan: {ex.Message}", "Scan Error", MessageBoxButton.OK, MessageBoxImage.Error);
            TxtFooterStatus.Text = "Audit scan failed.";
        }
        finally
        {
            BtnRunAudit.IsEnabled = true;
        }
    }

    private async void BtnRunAudit_Click(object sender, RoutedEventArgs e)
    {
        await RunAuditScanAsync();
    }

    private void BtnSelectAll_Click(object sender, RoutedEventArgs e)
    {
        SetAllDetectionsSelection(true);
    }

    private void BtnDeselectAll_Click(object sender, RoutedEventArgs e)
    {
        SetAllDetectionsSelection(false);
    }

    private void ChkHeaderSelectAll_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.CheckBox chk)
        {
            SetAllDetectionsSelection(chk.IsChecked == true);
        }
    }

    private void DetectionCheckBox_Click(object sender, RoutedEventArgs e)
    {
        UpdateSelectedCountUI();
    }

    private void SetAllDetectionsSelection(bool isSelected)
    {
        foreach (var item in _currentDetections)
        {
            item.IsSelectedForRemediation = isSelected;
        }
        GridDetections.Items.Refresh();
        UpdateSelectedCountUI();
    }

    private void UpdateSelectedCountUI()
    {
        int total = _currentDetections.Count;
        int selected = _currentDetections.Count(d => d.IsSelectedForRemediation);
        TxtSelectedCount.Text = $"({selected} of {total} selected)";
        BtnApplyRemediation.IsEnabled = selected > 0;
        ChkHeaderSelectAll.IsChecked = total > 0 && selected == total;
    }

    private async void BtnUnlockSession_Click(object sender, RoutedEventArgs e)
    {
        var auth = await _authService.RequestProtectedActionAccessAsync(
            GetWindowHandle(),
            "Unlock Browser Guard Session",
            forcePrompt: true);

        if (auth.IsSuccess)
        {
            MessageBox.Show(
                "Windows Hello authentication verified! Session unlocked for protected actions.",
                "Session Unlocked",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(
                $"Authentication was not completed: {auth.Message}",
                "Authentication Result",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private async void BtnCaptureBaseline_Click(object sender, RoutedEventArgs e)
    {
        await ApproveCurrentStateAsBaselineAsync();
    }

    private async void BtnApproveCurrentAsBaseline_Click(object sender, RoutedEventArgs e)
    {
        await ApproveCurrentStateAsBaselineAsync();
    }

    private async Task ApproveCurrentStateAsBaselineAsync()
    {
        // Gated by Windows Hello
        var auth = await _authService.RequestProtectedActionAccessAsync(
            GetWindowHandle(),
            "Approve & Update Browser Guard Baseline");

        if (!auth.IsSuccess)
        {
            MessageBox.Show(
                $"Baseline update aborted. Windows Hello verification is required.\nReason: {auth.Message}",
                "Access Denied",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (MessageBox.Show(
            "Do you want to approve all currently installed extensions, search providers, and homepages as your trusted baseline?",
            "Confirm Baseline Update",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        _currentBaseline = await _baselineManager.CaptureAndSaveBaselineAsync(_currentInventory);
        UpdateBaselineUI();
        await RunAuditScanAsync();

        MessageBox.Show(
            "Trusted baseline updated and saved successfully! Detections re-evaluated.",
            "Baseline Saved",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private async void BtnAddAllowlistExt_Click(object sender, RoutedEventArgs e)
    {
        // Gated by Windows Hello
        var auth = await _authService.RequestProtectedActionAccessAsync(
            GetWindowHandle(),
            "Add Extension to Trusted Allowlist");

        if (!auth.IsSuccess)
        {
            MessageBox.Show(
                "Windows Hello verification is required before allowlisting extensions.",
                "Access Denied",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        string input = Microsoft.VisualBasic.Interaction.InputBox(
            "Enter the Extension ID to allowlist (e.g. kbfnbcaeplbcioakkpcpgfkobkghlhen):",
            "Allowlist Extension",
            "");

        if (!string.IsNullOrWhiteSpace(input))
        {
            input = input.Trim();
            if (!_config.CustomAllowlistedExtensions.Contains(input, StringComparer.OrdinalIgnoreCase))
            {
                _config.CustomAllowlistedExtensions.Add(input);
                if (_currentBaseline != null && !_currentBaseline.ApprovedExtensionIds.Contains(input, StringComparer.OrdinalIgnoreCase))
                {
                    _currentBaseline.ApprovedExtensionIds.Add(input);
                    await _baselineManager.CaptureAndSaveBaselineAsync(_currentInventory);
                }

                UpdateBaselineUI();
                await RunAuditScanAsync();

                MessageBox.Show($"Extension '{input}' added to trusted allowlist.", "Allowlisted", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }
    }

    private async void BtnRemoveSelectedExtension_Click(object sender, RoutedEventArgs e)
    {
        var selectedList = GridExtensions.SelectedItems.OfType<BrowserExtension>().ToList();
        if (selectedList.Count == 0 && GridExtensions.SelectedItem is BrowserExtension single)
        {
            selectedList.Add(single);
        }

        if (selectedList.Count == 0)
        {
            MessageBox.Show(
                "Please select an extension from the list first.",
                "No Extension Selected",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        // Explicit "Are you sure?" confirmation prompt
        string confirmMessage = selectedList.Count == 1
            ? $"Are you sure you want to remove the extension '{selectedList[0].Name}' ({selectedList[0].Id}) from {selectedList[0].Browser} ({selectedList[0].ProfileName})?\n\n" +
              $"• A safe rollback backup will be created in your local storage before removal.\n" +
              $"• IMPORTANT: Please make sure {selectedList[0].Browser} is closed completely so files are not locked.\n\n" +
              $"Do you want to proceed?"
            : $"Are you sure you want to remove the {selectedList.Count} selected extensions?\n\n" +
              $"• Safe rollback backups will be created for each item before removal.\n" +
              $"• IMPORTANT: Please make sure your browsers are closed completely so files are not locked.\n\n" +
              $"Do you want to proceed?";

        if (MessageBox.Show(
            confirmMessage,
            "Confirm Extension Removal",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        // Windows Hello Verification
        string authReason = selectedList.Count == 1
            ? $"Authenticate to remove extension '{selectedList[0].Name}'"
            : $"Authenticate to remove {selectedList.Count} extensions";

        var auth = await _authService.RequestProtectedActionAccessAsync(
            GetWindowHandle(),
            authReason);

        if (!auth.IsSuccess)
        {
            MessageBox.Show(
                $"Extension removal cancelled. Windows Hello verification is required.\nReason: {auth.Message}",
                "Access Denied",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        TxtFooterStatus.Text = $"Removing {selectedList.Count} extension(s)...";

        int successCount = 0;
        var errorMessages = new List<string>();
        string? lastManifest = null;

        foreach (var ext in selectedList)
        {
            var res = await _remediationEngine.RemoveExtensionAsync(ext);
            if (res.Success)
            {
                successCount++;
                if (res.RollbackManifestPath != null) lastManifest = res.RollbackManifestPath;
            }
            else
            {
                errorMessages.AddRange(res.Messages);
            }
        }

        await RunAuditScanAsync();

        if (errorMessages.Count == 0)
        {
            string detail = lastManifest != null
                ? $"\n\nRollback backup saved at:\n{lastManifest}"
                : string.Empty;

            MessageBox.Show(
                $"Successfully removed {successCount} extension(s).{detail}",
                "Extension Removed",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        else
        {
            string errSummary = string.Join("\n", errorMessages);
            MessageBox.Show(
                $"Completed with notices ({successCount} removed, {errorMessages.Count} failed/skipped):\n\n{errSummary}",
                "Removal Summary",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private async void BtnAllowlistSelectedFromInventory_Click(object sender, RoutedEventArgs e)
    {
        var selectedList = GridExtensions.SelectedItems.OfType<BrowserExtension>().ToList();
        if (selectedList.Count == 0 && GridExtensions.SelectedItem is BrowserExtension single)
        {
            selectedList.Add(single);
        }

        if (selectedList.Count == 0)
        {
            MessageBox.Show(
                "Please select an extension from the list first.",
                "No Extension Selected",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        string extNames = string.Join(", ", selectedList.Select(x => $"'{x.Name}'"));
        if (MessageBox.Show(
            $"Do you want to add {selectedList.Count} extension(s) ({extNames}) to your trusted allowlist?",
            "Confirm Allowlist",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        // Windows Hello Verification
        var auth = await _authService.RequestProtectedActionAccessAsync(
            GetWindowHandle(),
            $"Add {selectedList.Count} extension(s) to Trusted Allowlist");

        if (!auth.IsSuccess)
        {
            MessageBox.Show(
                $"Allowlisting cancelled. Windows Hello verification is required.\nReason: {auth.Message}",
                "Access Denied",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        foreach (var ext in selectedList)
        {
            if (!_config.CustomAllowlistedExtensions.Contains(ext.Id, StringComparer.OrdinalIgnoreCase))
            {
                _config.CustomAllowlistedExtensions.Add(ext.Id);
            }

            if (_currentBaseline != null && !_currentBaseline.ApprovedExtensionIds.Contains(ext.Id, StringComparer.OrdinalIgnoreCase))
            {
                _currentBaseline.ApprovedExtensionIds.Add(ext.Id);
            }
        }

        if (_currentBaseline != null)
        {
            await _baselineManager.CaptureAndSaveBaselineAsync(_currentInventory);
        }

        UpdateBaselineUI();
        await RunAuditScanAsync();

        MessageBox.Show(
            $"Added {selectedList.Count} extension(s) to the trusted allowlist.",
            "Allowlist Updated",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private async void BtnApplyRemediation_Click(object sender, RoutedEventArgs e)
    {
        var selected = _currentDetections.Where(d => d.IsSelectedForRemediation).ToList();
        if (selected.Count == 0)
        {
            MessageBox.Show("No items are selected for remediation.", "Remediation", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        bool isDryRun = ChkDryRun.IsChecked == true;

        if (!isDryRun)
        {
            // LIVE REMEDIATION: STRICTLY GATED BY WINDOWS HELLO
            var auth = await _authService.RequestProtectedActionAccessAsync(
                GetWindowHandle(),
                $"Authenticate to Remediate {selected.Count} Browser Items");

            if (!auth.IsSuccess)
            {
                MessageBox.Show(
                    $"Remediation canceled. Windows Hello verification is required.\nReason: {auth.Message}",
                    "Verification Required",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            if (MessageBox.Show(
                $"You are about to apply LIVE remediation to {selected.Count} item(s).\n\nA rollback manifest and backup will be created in your LocalAppData folder.\n\nProceed?",
                "Confirm Remediation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question) != MessageBoxResult.Yes)
            {
                return;
            }
        }

        TxtRemediationLogs.Text = $"Starting remediation for {selected.Count} items (Dry-Run: {isDryRun})...\n";

        var result = await _remediationEngine.ExecuteRemediationAsync(selected, isDryRun, _currentInventory);

        foreach (var msg in result.Messages)
        {
            TxtRemediationLogs.AppendText(msg + "\n");
        }

        if (result.RollbackManifestPath != null)
        {
            TxtRemediationLogs.AppendText($"[Rollback] Manifest saved to: {result.RollbackManifestPath}\n");
        }

        TxtRemediationLogs.ScrollToEnd();

        // Refresh Scan
        await RunAuditScanAsync();

        MessageBox.Show(
            $"Remediation completed. {result.RemediatedCount} items processed.\nReview the log output for details.",
            "Remediation Finished",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private void BtnOpenRecovery_Click(object sender, RoutedEventArgs e)
    {
        RemediationEngine.OpenOfficialBrowserRecovery(BrowserType.Edge);
    }

    private async void BtnExportHtmlReport_Click(object sender, RoutedEventArgs e)
    {
        string path = await ReportGenerator.GenerateHtmlReportAsync(
            _currentInventory,
            _currentDetections,
            _config.ReportsDirectory);

        TxtReportOutput.AppendText($"[HTML Export] {path}\n");
        if (MessageBox.Show($"HTML report generated:\n{path}\n\nOpen now?", "Report Generated", MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes)
        {
            Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
        }
    }

    private async void BtnExportJsonReport_Click(object sender, RoutedEventArgs e)
    {
        string path = await ReportGenerator.GenerateJsonReportAsync(
            _currentInventory,
            _currentDetections,
            _config.ReportsDirectory);

        TxtReportOutput.AppendText($"[JSON Export] {path}\n");
        MessageBox.Show($"JSON report generated:\n{path}", "Report Generated", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void BtnOpenReportsFolder_Click(object sender, RoutedEventArgs e)
    {
        if (!Directory.Exists(_config.ReportsDirectory)) Directory.CreateDirectory(_config.ReportsDirectory);
        Process.Start(new ProcessStartInfo { FileName = _config.ReportsDirectory, UseShellExecute = true });
    }

    // PROCESS LINEAGE MONITORING METHODS

    private void BtnStartProcessMonitor_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _processLineageMonitor.StartMonitoring(ProcessLineageAlert_Callback, scanIntervalSeconds: 2.0);
            _processMonitorStatsTimer.Start();

            BtnStartProcessMonitor.IsEnabled = false;
            BtnStopProcessMonitor.IsEnabled = true;

            TxtProcessMonitorStatus.Text = "Process Lineage Monitor: Active";
            TxtProcessMonitorStatus.Foreground = (System.Windows.Media.Brush)FindResource("SafeGreen");

            TxtFooterStatus.Text = "Process lineage monitoring started. Detecting browser exploits and macro attacks...";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error starting process monitor: {ex.Message}", "Process Monitor Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnStopProcessMonitor_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _processLineageMonitor.StopMonitoring();
            _processMonitorStatsTimer.Stop();

            BtnStartProcessMonitor.IsEnabled = true;
            BtnStopProcessMonitor.IsEnabled = false;

            TxtProcessMonitorStatus.Text = "Process Lineage Monitor: Stopped";
            TxtProcessMonitorStatus.Foreground = (System.Windows.Media.Brush)FindResource("WarningOrange");

            TxtFooterStatus.Text = "Process lineage monitoring stopped.";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Error stopping process monitor: {ex.Message}", "Process Monitor Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnClearProcessAlerts_Click(object sender, RoutedEventArgs e)
    {
        _processAlerts.Clear();
        TxtFooterStatus.Text = "Process lineage alerts cleared.";
    }

    private void ProcessLineageAlert_Callback(ProcessAnomaly anomaly)
    {
        // Dispatch to UI thread
        Dispatcher.Invoke(() =>
        {
            _processAlerts.Insert(0, anomaly); // Add to top of list

            // Keep only last 100 alerts
            if (_processAlerts.Count > 100)
            {
                _processAlerts.RemoveAt(_processAlerts.Count - 1);
            }

            // Update footer status
            TxtFooterStatus.Text = $"🚨 CRITICAL: {anomaly.Reason} - {anomaly.ParentName} → {anomaly.ProcessName} (PID {anomaly.Pid})";

            // Show popup for CRITICAL alerts
            if (anomaly.Severity == "CRITICAL")
            {
                var result = MessageBox.Show(
                    $"CRITICAL PROCESS EXPLOIT DETECTED!\n\n" +
                    $"Reason: {anomaly.Reason}\n" +
                    $"Process: {anomaly.ProcessName} (PID {anomaly.Pid})\n" +
                    $"Parent: {anomaly.ParentName} (PID {anomaly.ParentPid})\n" +
                    $"Signed: {(anomaly.IsSigned ? "Yes" : "No")}\n" +
                    $"{(anomaly.Signer != null ? $"Signer: {anomaly.Signer}\n" : "")}\n" +
                    $"Command: {anomaly.CommandLine}\n\n" +
                    $"This may indicate an active browser exploit or macro attack.\n" +
                    $"The process has been logged for investigation.\n\n" +
                    $"Do you want to view the process in Task Manager?",
                    "Browser Exploit Detected",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Error);

                if (result == MessageBoxResult.Yes)
                {
                    Process.Start(new ProcessStartInfo { FileName = "taskmgr.exe", UseShellExecute = true });
                }
            }
        });
    }

    private void ProcessMonitorStatsTimer_Tick(object? sender, EventArgs e)
    {
        try
        {
            int monitoredProcesses = Process.GetProcesses().Length;
            int cacheSize = 0; // TODO: Get actual cache size from monitor
            int alertCount = _processAlerts.Count;

            TxtProcessMonitorStats.Text = $"Monitored Processes: {monitoredProcesses} | Signature Cache: {cacheSize} | Alerts: {alertCount}";
        }
        catch
        {
            // Ignore timer errors
        }
    }
}