using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

sealed class ProxyFixture : IAsyncDisposable
{
    readonly TcpListener listener = new(IPAddress.Loopback, 0);
    readonly CancellationTokenSource stop = new(TimeSpan.FromSeconds(12));
    readonly X509Certificate2 certificate;
    readonly Task server;
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public string Address => $"http://127.0.0.1:{Port}";
    public string? Sni { get; private set; }
    public List<string> Requests { get; } = [];
    public byte[] Der => certificate.RawData;
    public ProxyFixture(string behavior = "tunnel")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=service.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("service.test"); request.CertificateExtensions.Add(san.Build());
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
        certificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.DefaultKeySet);
        listener.Start(); server = Serve(behavior);
    }
    async Task Serve(string behavior)
    {
        try {
            for (int attempt = 0; attempt < (behavior == "basic" ? 2 : 1); attempt++) {
                using var client = await listener.AcceptTcpClientAsync(stop.Token);
                using var outerTls = behavior == "https-untrusted" ? new SslStream(client.GetStream()) : null;
                if (outerTls is not null) await outerTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, stop.Token);
                Stream stream = outerTls is null ? client.GetStream() : outerTls;
                string header = await ReadHeader(stream, stop.Token); Requests.Add(header);
                if (behavior == "silent") { await Task.Delay(Timeout.Infinite, stop.Token); return; }
                if (behavior is "windows" or "windows-chunked") await WindowsAuthentication(stream, header, behavior == "windows-chunked");
                if (behavior == "basic" && attempt == 0) {
                    await Reply(stream, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); continue;
                }
                if (behavior == "basic" && !header.Contains("Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("test-user:test-secret"))))
                    throw new Exception("Expected Basic authorization missing");
                if (behavior is "407" or "403") {
                    await Reply(stream, $"HTTP/1.1 {behavior} Denied\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"); return;
                }
                if (behavior == "malformed") { await Reply(stream, "not HTTP\r\n\r\n"); return; }
                if (behavior == "oversized") { await Reply(stream, "HTTP/1.1 200 OK\r\nX-Padding: " + new string('a', 35000) + "\r\n\r\n"); return; }
                // Successful CONNECT must switch immediately to TLS, even if the peer erroneously sends Content-Length.
                await Reply(stream, "HTTP/1.1 200 Connection Established\r\nContent-Length: 999\r\n\r\n");
                using var tls = new SslStream(stream);
                await tls.AuthenticateAsServerAsync((_, hello, _, _) => {
                    Sni = hello.ServerName;
                    return ValueTask.FromResult(new SslServerAuthenticationOptions { ServerCertificate = certificate, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 });
                }, null, stop.Token);
                return;
            }
        } catch (Exception e) when (e is OperationCanceledException or IOException or SocketException or ObjectDisposedException or AuthenticationException) { }
    }
    static async Task Reply(Stream stream, string data) => await stream.WriteAsync(Encoding.ASCII.GetBytes(data));
    async Task WindowsAuthentication(Stream stream, string first, bool chunked)
    {
        if (first.Contains("Proxy-Authorization:")) throw new Exception("Windows credentials were sent before challenge");
        using var auth = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions {
            Package = "NTLM", Credential = CredentialCache.DefaultNetworkCredentials, RequiredProtectionLevel = ProtectionLevel.None
        });
        await Reply(stream, "HTTP/1.1 407 Auth\r\nProxy-Authenticate: NTLM\r\nContent-Length: 4\r\n\r\ntest");
        for (int round = 0; round < 3; round++) {
            string request = await ReadHeader(stream, stop.Token); Requests.Add(request);
            string prefix = "Proxy-Authorization: NTLM ";
            string line = request.Split("\r\n").FirstOrDefault(l => l.StartsWith(prefix)) ?? throw new Exception("NTLM authorization missing");
            string? outgoing = auth.GetOutgoingBlob(line[prefix.Length..], out var status);
            if (status == NegotiateAuthenticationStatusCode.Completed) return;
            if (status != NegotiateAuthenticationStatusCode.ContinueNeeded || outgoing is null) throw new Exception($"Local Windows server auth failed: {status}");
            await Reply(stream, $"HTTP/1.1 407 Auth\r\nProxy-Authenticate: NTLM {outgoing}\r\n" + (chunked ? "Transfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\nX-Test: ok\r\n\r\n" : "Content-Length: 0\r\n\r\n"));
        }
        throw new Exception("NTLM authentication did not complete");
    }
    public static async Task<string> ReadHeader(Stream stream, CancellationToken token)
    {
        using var data = new MemoryStream(); var one = new byte[1];
        while (data.Length < 65536) {
            if (await stream.ReadAsync(one, token) == 0) throw new IOException("Header closed"); data.WriteByte(one[0]);
            if (data.Length >= 4 && Encoding.ASCII.GetString(data.GetBuffer(), (int)data.Length - 4, 4) == "\r\n\r\n") return Encoding.ASCII.GetString(data.ToArray());
        }
        throw new IOException("Header too long");
    }
    public async ValueTask DisposeAsync() { stop.Cancel(); listener.Stop(); try { await server; } finally { certificate.Dispose(); stop.Dispose(); } }
}

sealed class PacFixture : IAsyncDisposable
{
    readonly TcpListener listener = new(IPAddress.Loopback, 0);
    readonly CancellationTokenSource stop = new(TimeSpan.FromSeconds(12));
    readonly Task server;
    public string Url => $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/config.pac";
    public PacFixture(string script)
    {
        listener.Start(); server = Task.Run(async () => {
            try {
                while (!stop.IsCancellationRequested) {
                    using var client = await listener.AcceptTcpClientAsync(stop.Token); var stream = client.GetStream();
                    await ProxyFixture.ReadHeader(stream, stop.Token);
                    var bytes = Encoding.ASCII.GetBytes(script);
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n"), stop.Token);
                    await stream.WriteAsync(bytes, stop.Token);
                }
            } catch (Exception e) when (e is OperationCanceledException or IOException or SocketException) { }
        });
    }
    public async ValueTask DisposeAsync() { stop.Cancel(); listener.Stop(); await server; stop.Dispose(); }
}
