namespace BrowserGuard.Core.Auth;

public enum AuthStatus
{
    Verified,
    Cancelled,
    Unavailable,
    Failed
}

public class AuthResult
{
    public AuthStatus Status { get; set; }
    public string Message { get; set; } = string.Empty;
    public bool IsSuccess => Status == AuthStatus.Verified;
    public DateTime? SessionExpiresAtUtc { get; set; }
}

public interface IAuthenticationService
{
    Task<bool> IsWindowsHelloAvailableAsync();
    bool IsSessionActive();
    DateTime? GetSessionExpirationUtc();
    void InvalidateSession();
    Task<AuthResult> RequestProtectedActionAccessAsync(IntPtr windowHandle, string promptMessage, bool forcePrompt = false);
}
