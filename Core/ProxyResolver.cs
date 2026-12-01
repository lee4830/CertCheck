using System.ComponentModel;
using System.Net.Http;
using System.Net;
using System.Runtime.InteropServices;

namespace CertificateChecker;

internal static class ProxyResolver
{
    public static async Task<Uri?> ResolveAsync(Target target, CancellationToken token)
    {
        if (target.Proxy is not { } settings) return null;
        var destination = new UriBuilder("https", target.Host, target.Port).Uri;
        Uri? address = settings.Mode switch {
            ProxyMode.Manual => new Uri(settings.Address),
            ProxyMode.System => await Task.Run(() => ResolveSystem(destination, settings, target.TimeoutSeconds)).WaitAsync(token).ConfigureAwait(false),
            ProxyMode.Pac => await Task.Run(() => ResolvePac(destination, settings, target.TimeoutSeconds)).WaitAsync(token).ConfigureAwait(false),
            _ => throw new ArgumentException("지원하지 않는 프록시 모드입니다.")
        };
        if (address is null || address == destination) return null;
        return new Uri(ProxySettings.Parse(ProxyMode.Manual, address.AbsoluteUri, settings.Authentication)!.Address);
    }
    static Uri? ResolveSystem(Uri destination, ProxySettings settings, int timeoutSeconds)
    {
        var system = HttpClient.DefaultProxy;
        // The built-in .NET Windows provider can hide PAC failures as DIRECT. Evaluate configured
        // PAC/WPAD through WinHTTP ourselves; keep explicit process/environment proxy overrides.
        bool environmentProxy = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" }.Any(n => !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(n)));
        if (OperatingSystem.IsWindows() && system is not WebProxy && !environmentProxy) {
            UserProxyConfig config = default;
            try {
                if (!WinHttpGetIEProxyConfigForCurrentUser(out config)) throw new IOException($"Windows 사용자 프록시 설정을 읽지 못했습니다 (Windows {Marshal.GetLastWin32Error()}).");
                string url = Marshal.PtrToStringUni(config.AutoConfigUrl) ?? "";
                if (url.Length > 0 || config.AutoDetect) {
                    if (url.Length > 0) url = ProxySettings.Parse(ProxyMode.Pac, url, settings.Authentication)!.Address;
                    return ResolvePac(destination, new(ProxyMode.Pac, url, settings.Authentication), timeoutSeconds, config.AutoDetect);
                }
            } finally {
                if (config.AutoConfigUrl != IntPtr.Zero) GlobalFree(config.AutoConfigUrl);
                if (config.Proxy != IntPtr.Zero) GlobalFree(config.Proxy);
                if (config.Bypass != IntPtr.Zero) GlobalFree(config.Bypass);
            }
        }
        return system.IsBypassed(destination) ? null : system.GetProxy(destination);
    }
    static Uri? ResolvePac(Uri destination, ProxySettings settings, int timeoutSeconds, bool autoDetect = false)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("PAC URL 평가는 Windows에서 지원합니다.");
        IntPtr session = WinHttpOpen("CertCheck/1.1", 1, null, null, 0);
        if (session == IntPtr.Zero) throw new IOException("Windows PAC 세션을 열 수 없습니다.");
        ProxyInfo info = default;
        try {
            int ms = timeoutSeconds * 1000;
            if (!WinHttpSetTimeouts(session, ms, ms, ms, ms)) throw new IOException("Windows PAC 제한 시간을 설정하지 못했습니다.");
            var options = new AutoProxyOptions { Flags = (settings.Address.Length > 0 ? 2u : 0u) | (autoDetect ? 1u : 0u), AutoDetectFlags = autoDetect ? 3u : 0u,
                AutoConfigUrl = settings.Address.Length > 0 ? settings.Address : null, AutoLogon = settings.Authentication == ProxyAuthentication.Windows };
            if (!WinHttpGetProxyForUrl(session, destination.AbsoluteUri, ref options, out info)) {
                int error = Marshal.GetLastWin32Error();
                throw new IOException($"PAC 조회 실패 (Windows {error}): {new Win32Exception(error).Message}");
            }
            if (info.AccessType == 1) return null;
            string list = Marshal.PtrToStringUni(info.Proxy) ?? "";
            string first = list.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (first.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)) return null;
            if (first.StartsWith("PROXY ", StringComparison.OrdinalIgnoreCase)) first = first[6..].Trim();
            if (first.StartsWith("HTTPS ", StringComparison.OrdinalIgnoreCase)) first = "https://" + first[6..].Trim();
            if (first.StartsWith("http=", StringComparison.OrdinalIgnoreCase) || first.StartsWith("https=", StringComparison.OrdinalIgnoreCase)) first = first[(first.IndexOf('=') + 1)..];
            if (first.Length == 0 || first.StartsWith("SOCKS", StringComparison.OrdinalIgnoreCase)) throw new IOException("PAC이 지원하지 않는 경로를 반환했습니다. HTTP(S) 프록시를 사용하세요.");
            return new Uri(ProxySettings.Parse(ProxyMode.Manual, first, settings.Authentication)!.Address);
        }
        finally {
            if (info.Proxy != IntPtr.Zero) GlobalFree(info.Proxy);
            if (info.Bypass != IntPtr.Zero) GlobalFree(info.Bypass);
            WinHttpCloseHandle(session);
        }
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct AutoProxyOptions
    {
        public uint Flags, AutoDetectFlags;
        [MarshalAs(UnmanagedType.LPWStr)] public string? AutoConfigUrl;
        public IntPtr Reserved;
        public uint ReservedValue;
        [MarshalAs(UnmanagedType.Bool)] public bool AutoLogon;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProxyInfo { public uint AccessType; public IntPtr Proxy, Bypass; }
    [StructLayout(LayoutKind.Sequential)] struct UserProxyConfig { [MarshalAs(UnmanagedType.Bool)] public bool AutoDetect; public IntPtr AutoConfigUrl, Proxy, Bypass; }
    [DllImport("winhttp.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool WinHttpGetIEProxyConfigForCurrentUser(out UserProxyConfig result);
    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr WinHttpOpen(string userAgent, uint accessType, string? proxy, string? bypass, uint flags);
    [DllImport("winhttp.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool WinHttpSetTimeouts(IntPtr session, int resolve, int connect, int send, int receive);
    [DllImport("winhttp.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] static extern bool WinHttpGetProxyForUrl(IntPtr session, string url, ref AutoProxyOptions options, out ProxyInfo result);
    [DllImport("winhttp.dll")] [return: MarshalAs(UnmanagedType.Bool)] static extern bool WinHttpCloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern IntPtr GlobalFree(IntPtr handle);
}
