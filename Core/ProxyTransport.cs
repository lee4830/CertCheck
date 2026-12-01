using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Principal;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using System.Text.RegularExpressions;

namespace CertificateChecker;

internal sealed class TransportConnection(TcpClient tcp, Stream stream, CancellationTokenRegistration registration) : IDisposable
{
    public Stream Stream { get; } = stream;
    public string Endpoint => tcp.Client.RemoteEndPoint?.ToString() ?? "";
    public void Dispose() { registration.Dispose(); try { Stream.Dispose(); } finally { tcp.Dispose(); } }
}

internal static class ProxyTransport
{
    public static async Task<TransportConnection> OpenAsync(Target target, ProbeResult result, ProxyCredentials? credentials, CancellationToken token)
    {
        result.ConnectionStage = "프록시 설정 / PAC";
        result.ConnectionRoute = target.Proxy is null ? "직접 연결" : $"{target.Proxy.Mode} 설정 확인 중 (경로 미확정)";
        var proxy = await ProxyResolver.ResolveAsync(target, token).ConfigureAwait(false);
        if (proxy is null) {
            result.ConnectionRoute = target.Proxy is null ? "직접 연결" : $"{target.Proxy.Mode} 설정 → DIRECT / 우회 대상";
            result.ConnectionStage = "대상 DNS / TCP";
            var addresses = await Dns.GetHostAddressesAsync(target.Host, token).ConfigureAwait(false);
            result.DnsAddresses = addresses.Select(a => a.ToString()).ToArray();
            result.DnsNote = "로컬 DNS 후보 · 실제 TCP 접속 주소는 아래에 표시합니다.";
            return await ConnectAsync(addresses, target.Port, null, target, token).ConfigureAwait(false);
        }
        result.ProxyAddress = proxy.AbsoluteUri;
        result.ConnectionRoute = $"{target.Proxy!.Mode} → {proxy.Scheme.ToUpperInvariant()} CONNECT {proxy.Host}:{proxy.Port} → {Authority(target)}";
        result.DnsNote = "대상 DNS는 프록시가 수행합니다. CONNECT로는 실제 대상 IP를 확인할 수 없습니다. TCP 접속 주소는 프록시 주소입니다.";
        string? authorization = null;
        string? package = null;
        NegotiateAuthentication? negotiate = null;
        ChannelBinding? binding = null;
        TransportConnection? connection = null;
        int reconnects = 0;
        try {
            for (int round = 0; round < 6; round++) {
                if (connection is null) {
                    result.ConnectionStage = "프록시 DNS / TCP";
                    var addresses = await Dns.GetHostAddressesAsync(proxy.IdnHost, token).ConfigureAwait(false);
                    connection = await ConnectAsync(addresses, proxy.Port, proxy.Scheme == "https" ? proxy.IdnHost : null, target, token).ConfigureAwait(false);
                    result.RemoteEndpoint = connection.Endpoint;
                }
                result.ConnectionStage = "프록시 CONNECT";
                string request = $"CONNECT {Authority(target)} HTTP/1.1\r\nHost: {Authority(target)}\r\nProxy-Connection: Keep-Alive\r\nConnection: Keep-Alive\r\n";
                if (authorization is not null) request += $"Proxy-Authorization: {authorization}\r\n";
                await connection.Stream.WriteAsync(Encoding.ASCII.GetBytes(request + "\r\n"), token).ConfigureAwait(false);
                var response = await ReadResponse(connection.Stream, token).ConfigureAwait(false);
                result.ProxyStatusCode = response.Code;
                if (response.Code is >= 200 and < 300) {
                    if (negotiate is not null && package is not null && Challenge(response, package) is { Length: > 0 } finalToken) {
                        negotiate.GetOutgoingBlob(finalToken, out var status);
                        if (status > NegotiateAuthenticationStatusCode.ContinueNeeded) throw new IOException("프록시 Windows 인증의 최종 토큰을 확인하지 못했습니다.");
                    }
                    var completed = connection; connection = null; return completed;
                }
                if (response.Code != 407) throw new IOException($"프록시 CONNECT가 HTTP {response.Code}로 거부되었습니다. 프록시의 대상 도메인/포트 허용 정책을 확인하세요.");
                var authentication = target.Proxy.Authentication;
                if (authentication == ProxyAuthentication.None) throw new IOException("HTTP 407: 프록시 인증이 필요합니다. 프록시 설정에서 인증 방식을 선택하세요.");
                if (authentication == ProxyAuthentication.Basic) {
                    if (authorization is not null) throw new IOException("HTTP 407: 프록시 아이디/비밀번호 인증이 실패했습니다.");
                    if (!HasScheme(response, "Basic")) throw new IOException("HTTP 407: 프록시가 Basic 인증을 제공하지 않습니다. Windows 통합 인증 설정을 확인하세요.");
                    if (credentials is null || string.IsNullOrWhiteSpace(credentials.UserName) || credentials.UserName.Contains(':') || credentials.UserName.Any(char.IsControl))
                        throw new IOException("HTTP 407: Basic 인증 아이디/비밀번호를 입력하세요. 아이디에는 콜론과 제어 문자를 사용할 수 없습니다.");
                    authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials.UserName + ":" + credentials.Password));
                    connection.Dispose(); connection = null; continue;
                }
                if (!OperatingSystem.IsWindows()) throw new IOException("Windows 통합 프록시 인증은 Windows에서 지원합니다.");
                if (package is null) {
                    package = HasScheme(response, "Negotiate") ? "Negotiate" : HasScheme(response, "NTLM") ? "NTLM" : null;
                    if (package is null) throw new IOException("HTTP 407: 프록시가 Negotiate/NTLM 인증을 제공하지 않습니다.");
                    binding = connection.Stream is SslStream ssl ? ssl.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint) : null;
                    negotiate = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions {
                        Package = package, Credential = CredentialCache.DefaultNetworkCredentials, TargetName = "HTTP/" + proxy.IdnHost,
                        RequiredProtectionLevel = ProtectionLevel.None, AllowedImpersonationLevel = TokenImpersonationLevel.Identification, Binding = binding
                    });
                }
                string? incoming = Challenge(response, package);
                string? outgoing = negotiate!.GetOutgoingBlob(incoming, out var authStatus);
                if (authStatus > NegotiateAuthenticationStatusCode.ContinueNeeded || outgoing is null) throw new IOException($"HTTP 407: Windows 통합 프록시 인증에 실패했습니다 ({authStatus}).");
                authorization = package + " " + outgoing;
                if (response.Closes || !await DrainResponse(connection.Stream, response, token).ConfigureAwait(false)) {
                    if (!string.IsNullOrEmpty(incoming) || ++reconnects > 1) throw new IOException("HTTP 407: 프록시가 Windows 인증 중 연결을 종료했습니다. 연결 유지 정책을 확인하세요.");
                    connection.Dispose(); connection = null;
                }
            }
            throw new IOException("HTTP 407: 프록시 인증의 최대 재시도 횟수를 초과했습니다.");
        }
        finally { negotiate?.Dispose(); binding?.Dispose(); connection?.Dispose(); }
    }
    static string Authority(Target target) => $"{(target.Host.Contains(':') ? "[" + target.Host + "]" : target.Host)}:{target.Port}";
    static async Task<TransportConnection> ConnectAsync(IPAddress[] addresses, int port, string? tlsHost, Target target, CancellationToken token)
    {
        var tcp = new TcpClient(); var registration = token.Register(() => tcp.Dispose()); Stream? stream = null;
        try {
            await tcp.ConnectAsync(addresses, port, token).ConfigureAwait(false);
            stream = tcp.GetStream(); stream.ReadTimeout = stream.WriteTimeout = target.TimeoutSeconds * 1000;
            if (tlsHost is not null) {
                var ssl = new SslStream(stream); stream = ssl;
                // The outer proxy connection must be trusted; only the inner server TLS is diagnostic.
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = tlsHost }, token).ConfigureAwait(false);
            }
            return new(tcp, stream, registration);
        } catch { registration.Dispose(); stream?.Dispose(); tcp.Dispose(); throw; }
    }
    sealed record Response(int Code, Dictionary<string, List<string>> Headers)
    {
        public string Value(string name) => Headers.TryGetValue(name, out var values) ? string.Join(",", values) : "";
        public bool Closes => Value("Connection").Contains("close", StringComparison.OrdinalIgnoreCase) || Value("Proxy-Connection").Contains("close", StringComparison.OrdinalIgnoreCase);
    }
    static async Task<Response> ReadResponse(Stream stream, CancellationToken token)
    {
        for (int interim = 0; interim < 5; interim++) {
            string header = await ReadHeader(stream, token).ConfigureAwait(false); var lines = header.Split("\r\n");
            var status = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (status.Length < 2 || status[0] is not ("HTTP/1.0" or "HTTP/1.1") || status[1].Length != 3 || !int.TryParse(status[1], out int code) || code < 100 || code > 599)
                throw new IOException("프록시가 올바른 HTTP CONNECT 응답을 보내지 않았습니다.");
            var headers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in lines.Skip(1).Where(l => l.Length > 0)) {
                int colon = line.IndexOf(':');
                if (colon < 1 || char.IsWhiteSpace(line[0])) throw new IOException("프록시 HTTP 응답 헤더 형식이 잘못되었습니다.");
                var name = line[..colon]; if (!headers.TryGetValue(name, out var values)) headers[name] = values = [];
                values.Add(line[(colon + 1)..].Trim());
            }
            if (code >= 200) return new(code, headers);
        }
        throw new IOException("프록시 HTTP 중간 응답이 너무 많습니다.");
    }
    static async Task<string> ReadHeader(Stream stream, CancellationToken token)
    {
        var bytes = new byte[32768]; var one = new byte[1]; int used = 0;
        while (used < bytes.Length) {
            if (await stream.ReadAsync(one, token).ConfigureAwait(false) == 0) throw new IOException("프록시가 CONNECT 응답 전에 연결을 종료했습니다.");
            bytes[used++] = one[0];
            if (used >= 4 && bytes[used-4] == 13 && bytes[used-3] == 10 && bytes[used-2] == 13 && bytes[used-1] == 10)
                return Encoding.ASCII.GetString(bytes, 0, used);
        }
        throw new IOException("프록시 응답 헤더가 32KB 제한을 초과했습니다.");
    }
    static bool HasScheme(Response response, string scheme) => response.Headers.TryGetValue("Proxy-Authenticate", out var values)
        && values.Any(v => Regex.IsMatch(v, @"(?:^|,\s*)" + scheme + @"(?:\s|,|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant));
    static string? Challenge(Response response, string scheme)
    {
        if (!response.Headers.TryGetValue("Proxy-Authenticate", out var values)) return null;
        foreach (var v in values) {
            var match = Regex.Match(v, @"(?:^|,\s*)" + scheme + @"(?:\s+([A-Za-z0-9+/=]+))?(?=\s*(?:,|$))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            if (match.Success) return match.Groups[1].Value;
        }
        return null;
    }
    static async Task<bool> DrainResponse(Stream stream, Response response, CancellationToken token)
    {
        // Connection-based auth needs an unambiguous, bounded body before the next CONNECT.
        string encoding = response.Value("Transfer-Encoding");
        if (encoding.Length > 0) {
            if (!encoding.Equals("chunked", StringComparison.OrdinalIgnoreCase) || response.Value("Content-Length").Length > 0) return false;
            long total = 0;
            var crlf = new byte[2]; var scratch = new byte[4096];
            while (true) {
                string line = await ReadLine(stream, token).ConfigureAwait(false);
                if (!long.TryParse(line.Split(';')[0].Trim(), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out long size)
                    || size < 0 || size > 1_048_576 - total) throw new IOException("프록시 인증 응답의 청크 크기가 잘못되었거나 1MB 제한을 초과했습니다.");
                if (size == 0) {
                    int trailerBytes = 0;
                    while ((line = await ReadLine(stream, token).ConfigureAwait(false)).Length > 0) {
                        trailerBytes += line.Length + 2;
                        if (trailerBytes > 32768) throw new IOException("프록시 인증 응답의 트레일러가 너무 큽니다.");
                    }
                    return true;
                }
                total += size;
                while (size > 0) {
                    int read = await stream.ReadAsync(scratch.AsMemory(0, (int)Math.Min(size, scratch.Length)), token).ConfigureAwait(false);
                    if (read == 0) return false; size -= read;
                }
                await stream.ReadExactlyAsync(crlf, token).ConfigureAwait(false);
                if (crlf[0] != 13 || crlf[1] != 10) throw new IOException("프록시 인증 응답의 청크 경계가 잘못되었습니다.");
            }
        }
        if (!long.TryParse(response.Value("Content-Length"), out long length) || length < 0 || length > 1_048_576) return false;
        var buffer = new byte[4096];
        while (length > 0) {
            int read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(length, buffer.Length)), token).ConfigureAwait(false);
            if (read == 0) return false; length -= read;
        }
        return true;
    }
    static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        var bytes = new byte[8192]; var one = new byte[1]; int used = 0;
        while (used < bytes.Length) {
            if (await stream.ReadAsync(one, token).ConfigureAwait(false) == 0) throw new IOException("프록시 인증 응답이 중간에 종료되었습니다.");
            bytes[used++] = one[0];
            if (used >= 2 && bytes[used - 2] == 13 && bytes[used - 1] == 10) return Encoding.ASCII.GetString(bytes, 0, used - 2);
        }
        throw new IOException("프록시 인증 응답의 행이 너무 깁니다.");
    }
}
