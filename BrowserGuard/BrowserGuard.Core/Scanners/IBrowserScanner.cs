using BrowserGuard.Core.Models;

namespace BrowserGuard.Core.Scanners;

public interface IBrowserScanner
{
    string ScannerName { get; }
    Task ScanAsync(BrowserInventory inventory, CancellationToken cancellationToken = default);
}
