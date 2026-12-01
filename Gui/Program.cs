using CertificateChecker;
namespace CertificateChecker.Gui;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Length > 0) {
            if (args.Length < 5 || args[0] != "--probe" || !int.TryParse(args[2], out int port)) return 64;
            try {
                var proxyMode = ProxyMode.Direct; string address = ""; var authentication = ProxyAuthentication.None; bool routeSelected = false;
                for (int i = 5; i < args.Length; i++) {
                    string option = args[i];
                    string Value() => ++i < args.Length ? args[i] : throw new ArgumentException("옵션 값이 누락되었습니다.");
                    if (option == "--proxy-auth") {
                        authentication = Value().ToLowerInvariant() switch { "none" => ProxyAuthentication.None, "windows" => ProxyAuthentication.Windows, _ => throw new ArgumentException("CLI 인증은 none 또는 windows를 사용하세요. Basic 비밀번호는 GUI에서 입력하세요.") };
                    } else {
                        if (routeSelected) throw new ArgumentException("프록시 연결 방식은 하나만 지정하세요.");
                        proxyMode = option switch { "--proxy" => ProxyMode.Manual, "--pac" => ProxyMode.Pac, "--system-proxy" => ProxyMode.System, _ => throw new ArgumentException("알 수 없는 CLI 옵션입니다.") };
                        if (proxyMode is ProxyMode.Manual or ProxyMode.Pac) address = Value();
                        routeSelected = true;
                    }
                }
                if (authentication != ProxyAuthentication.None && !routeSelected) throw new ArgumentException("프록시 인증에는 연결 방식을 지정하세요.");
                var proxy = ProxySettings.Parse(proxyMode, address, authentication);
                var target = Target.Parse(args[1], port, args[3] == "-" ? "" : args[3], true, proxy: proxy);
                var result = Probe.QueryAsync(target).GetAwaiter().GetResult();
                Exports.Save(result, ExportFormat.Json, args[4]);
                return result.HandshakeComplete ? (result.HostnameMatch == true && result.OsChainValid == true ? 0 : 2) : 1;
            } catch (Exception e) {
                File.WriteAllText(args[4], System.Text.Json.JsonSerializer.Serialize(new { Error = e.Message })); return e is ArgumentException ? 64 : 1;
            }
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }
}
