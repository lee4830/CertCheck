using CertificateChecker;

namespace CertificateChecker.Gui;

sealed class ProxyDialog : Form
{
    readonly ComboBox mode = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill, AccessibleName = "프록시 연결 방식" };
    readonly TextBox address = new() { Dock = DockStyle.Fill, AccessibleName = "PAC URL 또는 프록시 주소" };
    readonly ComboBox authentication = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill, AccessibleName = "프록시 인증 방식" };
    readonly TextBox userName = new() { Dock = DockStyle.Fill, AccessibleName = "프록시 사용자 이름" };
    readonly TextBox password = new() { Dock = DockStyle.Fill, UseSystemPasswordChar = true, AccessibleName = "프록시 비밀번호" };
    readonly Label hint = new() { Dock = DockStyle.Fill, ForeColor = Color.DimGray };
    public ProxySettings? Settings { get; private set; }
    public ProxyCredentials? Credentials { get; private set; }
    public ProxyDialog(ProxySettings? settings, ProxyCredentials? credentials)
    {
        Text = "프록시 / PAC 설정"; Font = new Font("맑은 고딕", 10); StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = MinimizeBox = false; ClientSize = new Size(690, 405);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(18), ColumnCount = 2, RowCount = 7 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130)); layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 5; i++) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 43));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 43));
        mode.Items.AddRange(["직접 연결", "Windows 프록시 / PAC 설정 사용", "PAC URL 직접 입력", "프록시 서버 직접 입력"]);
        authentication.Items.AddRange(["인증 없음", "아이디 / 비밀번호 (Basic)", "현재 Windows 계정 (Negotiate / NTLM)"]);
        var labels = new[] { "연결 방식", "PAC / 프록시", "인증 방식", "아이디", "비밀번호" };
        var controls = new Control[] { mode, address, authentication, userName, password };
        for (int i = 0; i < controls.Length; i++) {
            layout.Controls.Add(new Label { Text = labels[i], Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, i);
            controls[i].Margin = new Padding(3, 5, 3, 5); layout.Controls.Add(controls[i], 1, i);
        }
        layout.Controls.Add(hint, 0, 5); layout.SetColumnSpan(hint, 2);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var save = new Button { Text = "적용", AutoSize = true }; var cancel = new Button { Text = "취소", AutoSize = true, DialogResult = DialogResult.Cancel };
        buttons.Controls.AddRange([save, cancel]); layout.Controls.Add(buttons, 1, 6); Controls.Add(layout);
        mode.SelectedIndex = (int)(settings?.Mode ?? ProxyMode.Direct); authentication.SelectedIndex = (int)(settings?.Authentication ?? ProxyAuthentication.None);
        address.Text = settings?.Address ?? ""; userName.Text = credentials?.UserName ?? ""; password.Text = credentials?.Password ?? "";
        mode.SelectedIndexChanged += (_, _) => UpdateFields(); authentication.SelectedIndexChanged += (_, _) => UpdateFields();
        save.Click += (_, _) => {
            try {
                Settings = ProxySettings.Parse((ProxyMode)mode.SelectedIndex, address.Text, (ProxyAuthentication)authentication.SelectedIndex);
                Credentials = Settings?.Authentication == ProxyAuthentication.Basic ? new ProxyCredentials(userName.Text, password.Text) : null;
                if (Credentials is { } c && (string.IsNullOrWhiteSpace(c.UserName) || c.UserName.Contains(':') || c.UserName.Any(char.IsControl)))
                    throw new ArgumentException("Basic 인증 아이디를 입력하세요. 콜론과 제어 문자는 사용할 수 없습니다.");
                DialogResult = DialogResult.OK; Close();
            } catch (ArgumentException e) { MessageBox.Show(this, e.Message, "프록시 설정 확인", MessageBoxButtons.OK, MessageBoxIcon.Information); }
        };
        AcceptButton = save; CancelButton = cancel; UpdateFields();
    }
    void UpdateFields()
    {
        var selected = (ProxyMode)mode.SelectedIndex;
        address.Enabled = selected is ProxyMode.Manual or ProxyMode.Pac; authentication.Enabled = selected != ProxyMode.Direct;
        userName.Enabled = password.Enabled = authentication.Enabled && authentication.SelectedIndex == (int)ProxyAuthentication.Basic;
        address.PlaceholderText = selected == ProxyMode.Pac ? "https://회사서버/proxy.pac" : "proxy.company.com:8080 또는 http(s)://서버:포트";
        hint.Text = selected switch {
            ProxyMode.Direct => "프록시를 사용하지 않고 대상 서버에 직접 연결합니다.",
            ProxyMode.System => "Windows의 프록시/PAC·우회 설정을 사용합니다. 환경 변수의 프록시 설정이 우선할 수 있습니다.\n선택된 실제 경로는 조회 결과에서 확인하세요.",
            ProxyMode.Pac => "Windows가 입력한 PAC URL을 대상 서버 주소에 대해 평가합니다. 첫 번째 경로만 사용합니다.\nPAC이 DIRECT를 반환하면 직접 연결하며, PAC 조회 실패는 오류로 표시합니다.",
            _ => "HTTP(S) 프록시에 CONNECT 터널을 요청합니다. 프록시의 허용 도메인·포트 정책이 적용됩니다."
        };
        hint.Text += "\n인증 정보는 저장하지 않습니다. HTTP 프록시의 Basic 인증은 암호화되지 않습니다.";
    }
}
