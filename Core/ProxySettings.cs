namespace CertificateChecker;

public enum ProxyMode { Direct, System, Pac, Manual }
public enum ProxyAuthentication { None, Basic, Windows }
public record ProxySettings(ProxyMode Mode, string Address, ProxyAuthentication Authentication)
{
    public static ProxySettings? Parse(ProxyMode mode, string address, ProxyAuthentication authentication)
    {
        if (!Enum.IsDefined(mode) || !Enum.IsDefined(authentication)) throw new ArgumentException("잘못된 프록시 설정입니다.");
        if (address is null) throw new ArgumentException("프록시 주소가 올바르지 않습니다.");
        if (mode == ProxyMode.Direct) return null;
        if (mode == ProxyMode.System) return new(mode, "", authentication);
        address = address.Trim();
        if (address.Any(char.IsControl)) throw new ArgumentException("프록시 주소에 제어 문자를 사용할 수 없습니다.");
        if (mode == ProxyMode.Manual && !address.Contains("://")) address = "http://" + address;
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https") || string.IsNullOrEmpty(uri.Host)
            || uri.Port is < 1 or > 65535 || uri.UserInfo.Length > 0 || uri.Fragment.Length > 0
            || (mode == ProxyMode.Manual && (uri.AbsolutePath != "/" || uri.Query.Length > 0)))
            throw new ArgumentException(mode == ProxyMode.Pac ? "PAC에는 HTTP(S) URL을 입력하세요. URL에 인증 정보는 넣지 마세요."
                : "프록시는 서버:포트 또는 HTTP(S) URL로 입력하세요. 경로·쿼리·인증 정보는 넣지 마세요.");
        return new(mode, new UriBuilder(uri) { Host = uri.IdnHost }.Uri.AbsoluteUri, authentication);
    }
}
public sealed class ProxyCredentials(string userName, string password)
{
    public string UserName { get; } = userName;
    public string Password { get; } = password;
    public override string ToString() => "ProxyCredentials (memory only)";
}
