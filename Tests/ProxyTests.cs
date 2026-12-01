using CertificateChecker;

static class ProxyTests
{
    public static async Task Published(string exe)
    {
        foreach (var mode in new[] { "manual", "pac", "windows" }) {
            await using var proxy = new ProxyFixture(mode == "windows" ? "windows" : "tunnel");
            await using var pac = new PacFixture($"function FindProxyForURL(url, host) {{ return 'PROXY 127.0.0.1:{proxy.Port}'; }}");
            var file = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
            try {
                var start = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
                foreach (string arg in new[] { "--probe", "only.proxy.invalid", "8443", "service.test", file, mode == "pac" ? "--pac" : "--proxy", mode == "pac" ? pac.Url : proxy.Address }) start.ArgumentList.Add(arg);
                if (mode == "windows") { start.ArgumentList.Add("--proxy-auth"); start.ArgumentList.Add("windows"); }
                using var process = System.Diagnostics.Process.Start(start)!;
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));
                var result = System.Text.Json.JsonSerializer.Deserialize<ProbeResult>(File.ReadAllText(file))!;
                Assert(process.ExitCode == 2 && result.HandshakeComplete && result.HostnameMatch == true && result.ServerChain[0].Der.SequenceEqual(proxy.Der), $"Published {mode}: {result.Error}");
            } finally { File.Delete(file); }
        }
    }
    static void Assert(bool value, string message) { if (!value) throw new Exception(message); }
    static void Reject(Action action) { try { action(); } catch (ArgumentException) { return; } throw new Exception("Invalid proxy settings accepted"); }
    public static void Run(Action<string, Action> test)
    {
        test("Proxy settings normalize manual endpoints and keep PAC paths", () => {
            var manual = ProxySettings.Parse(ProxyMode.Manual, " proxy.example:8080 ", ProxyAuthentication.Windows)!;
            Assert(manual.Address == "http://proxy.example:8080/", manual.Address);
            var pac = ProxySettings.Parse(ProxyMode.Pac, "https://proxy.example/config/company.pac?site=office", ProxyAuthentication.None)!;
            Assert(pac.Address.EndsWith("/config/company.pac?site=office"), "PAC URL changed");
            Assert(ProxySettings.Parse(ProxyMode.Direct, "ignored", ProxyAuthentication.Basic) is null, "Direct proxy not null");
            Assert(ProxySettings.Parse(ProxyMode.System, "ignored", ProxyAuthentication.None)!.Address == "", "System mode retained stale address");
        });
        test("Reject proxy URL credentials, injections and unsupported schemes", () => {
            foreach (var address in new[] { "http://user:secret@proxy:8080", "socks5://proxy:1080", "http://proxy:8080/path", "http://proxy:8080?x=1", "http://proxy:0", "http://proxy:65536", "proxy\r\nInjected: x" })
                Reject(() => ProxySettings.Parse(ProxyMode.Manual, address, ProxyAuthentication.None));
            Reject(() => ProxySettings.Parse(ProxyMode.Pac, "file:///config.pac", ProxyAuthentication.None));
            Reject(() => ProxySettings.Parse((ProxyMode)99, "", ProxyAuthentication.None));
            Reject(() => ProxySettings.Parse(ProxyMode.System, "", (ProxyAuthentication)99));
        });
        test("CONNECT delegates DNS to proxy and retains target certificate/SNI", () => Tunnel("tunnel").GetAwaiter().GetResult());
        test("Basic 407 authentication reconnects; secrets never enter history/exports", () => Tunnel("basic").GetAwaiter().GetResult());
        test("Explicit PAC URL selects proxy for connection host rather than SNI", () => Tunnel("pac").GetAwaiter().GetResult());
        test("Windows default proxy provider selects CONNECT route", () => Tunnel("system").GetAwaiter().GetResult());
        test("Windows NTLM proxy authentication completes on the same connection", () => Tunnel("windows").GetAwaiter().GetResult());
        test("Windows NTLM authentication drains chunked 407 bodies and trailers", () => Tunnel("windows-chunked").GetAwaiter().GetResult());
        test("PAC errors do not silently fall back to direct connections", () => PacError().GetAwaiter().GetResult());
        test("PAC DIRECT is honored and reported", () => PacDirect().GetAwaiter().GetResult());
        test("Untrusted HTTPS proxy is rejected before credentials or CONNECT", () => UntrustedProxy().GetAwaiter().GetResult());
        foreach (string behavior in new[] { "407", "403", "malformed", "oversized", "silent", "cancel" }) {
            var mode = behavior;
            test($"Proxy failure {mode} is bounded and diagnostic", () => Failure(mode).GetAwaiter().GetResult());
        }
    }
    static async Task PacError()
    {
        await using var pac = new PacFixture("this is not a valid PAC script!");
        var target = Target.Parse("127.0.0.1", 9, "", true, 5, proxy: ProxySettings.Parse(ProxyMode.Pac, pac.Url, ProxyAuthentication.None));
        var result = await Probe.QueryAsync(target);
        Assert(result.Error.Contains("PAC 조회 실패"), $"Invalid PAC was not rejected: {result.Error}");
        Assert(!result.ConnectionRoute.Contains("직접 연결"), "Failed PAC was misreported as direct");
    }
    static async Task PacDirect()
    {
        await using var pac = new PacFixture("function FindProxyForURL(url, host) { return 'DIRECT'; }");
        var target = Target.Parse("127.0.0.1", 9, "", true, 5, proxy: ProxySettings.Parse(ProxyMode.Pac, pac.Url, ProxyAuthentication.None));
        var result = await Probe.QueryAsync(target);
        Assert(result.ConnectionRoute.Contains("DIRECT") && result.ProxyAddress == "" && result.DnsAddresses.Contains("127.0.0.1"), "PAC DIRECT route not honored");
    }
    static async Task UntrustedProxy()
    {
        await using var proxy = new ProxyFixture("https-untrusted");
        var target = Target.Parse("only.proxy.invalid", 443, "", true, 5, proxy: ProxySettings.Parse(ProxyMode.Manual, proxy.Address.Replace("http:", "https:"), ProxyAuthentication.Basic));
        var result = await Probe.QueryAsync(target, proxyCredentials: new ProxyCredentials("test-user", "test-secret"));
        Assert(!result.HandshakeComplete && result.ServerChain.Count == 0 && proxy.Requests.Count == 0 && result.Error.Contains("AuthenticationException"), "Untrusted outer TLS accepted");
    }
    static async Task Tunnel(string behavior)
    {
        await using var proxy = new ProxyFixture(behavior is "basic" or "windows" or "windows-chunked" ? behavior : "tunnel");
        await using var pac = new PacFixture($"function FindProxyForURL(url, host) {{ if (host === 'only.proxy.invalid') return 'PROXY 127.0.0.1:{proxy.Port}'; return 'DIRECT'; }}");
        var settings = ProxySettings.Parse(behavior == "pac" ? ProxyMode.Pac : behavior == "system" ? ProxyMode.System : ProxyMode.Manual, behavior == "pac" ? pac.Url : proxy.Address, behavior == "basic" ? ProxyAuthentication.Basic : behavior.StartsWith("windows") ? ProxyAuthentication.Windows : ProxyAuthentication.None);
        var target = Target.Parse("only.proxy.invalid", 8443, "service.test", true, 8, proxy: settings);
        var priorProxy = System.Net.Http.HttpClient.DefaultProxy;
        ProbeResult result;
        try {
            if (behavior == "system") System.Net.Http.HttpClient.DefaultProxy = new System.Net.WebProxy(proxy.Address);
            result = await Probe.QueryAsync(target, proxyCredentials: new ProxyCredentials("test-user", "test-secret"));
        } finally { System.Net.Http.HttpClient.DefaultProxy = priorProxy; }
        Assert(result.HandshakeComplete, result.Error);
        Assert(result.HostnameMatch == true && result.OsChainValid == false, "Target trust/name validation lost");
        Assert(result.ServerChain.Count == 1 && result.ServerChain[0].Der.SequenceEqual(proxy.Der), "Target leaf lost");
        Assert(proxy.Sni == "service.test", "SNI changed to proxy");
        Assert(proxy.Requests.All(r => r.StartsWith("CONNECT only.proxy.invalid:8443 HTTP/1.1\r\n")), "Wrong CONNECT target");
        Assert(result.DnsAddresses.Length == 0, "Proxy route performed target DNS locally");
        var text = result.Json() + result.Report();
        string token = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("test-user:test-secret"));
        Assert(!text.Contains("test-secret") && !text.Contains("test-user") && !text.Contains(token), "Authentication data leaked");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + "-history.json");
        try {
            var history = new HistoryStore(path); history.Add(result);
            var stored = history.Read(); Assert(stored.Count == 1 && stored[0].Target.Proxy == settings, "Proxy history lost");
            Assert(!File.ReadAllText(path).Contains("test-secret") && !File.ReadAllText(path).Contains(token), "Stored credential leak");
        } finally { File.Delete(path); }
        if (behavior == "basic") {
            Assert(proxy.Requests.Count == 2 && !proxy.Requests[0].Contains("Proxy-Authorization:"), "Basic credentials sent before challenge");
        }
    }
    static async Task Failure(string behavior)
    {
        await using var proxy = new ProxyFixture(behavior == "cancel" ? "silent" : behavior);
        var target = Target.Parse("only.proxy.invalid", 443, "", true, behavior == "silent" ? 1 : 5,
            proxy: ProxySettings.Parse(ProxyMode.Manual, proxy.Address, ProxyAuthentication.None));
        using var cancel = new CancellationTokenSource(); if (behavior == "cancel") cancel.CancelAfter(200);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var result = await Probe.QueryAsync(target, cancel.Token).WaitAsync(TimeSpan.FromSeconds(8));
        Assert(!result.HandshakeComplete && result.ServerChain.Count == 0, "Proxy failure accepted");
        Assert(proxy.Requests.Count > 0, "Proxy was never contacted");
        Assert(result.Error.Length > 0 && !result.Error.Contains("only.proxy.invalid"), "Unexpected target DNS attempt or missing diagnostic");
        if (behavior is "407" or "403") Assert(result.Error.Contains(behavior), "Missing proxy HTTP status");
        Assert(watch.Elapsed.TotalSeconds < 7, "Proxy operation unbounded");
    }
}
