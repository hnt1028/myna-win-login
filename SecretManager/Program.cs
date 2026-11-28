using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace SecretManager;

// マイナンバーカードでのサインインに使う Windows アカウント（ユーザー名・パスワード）を変更するGUI。
// 保存前に、入力された情報で Windows に実際にサインインできるかを確認する。
// 保存形式は SetSecret と同じ（HKLM の Domain / UserName / Secret（DPAPI・マシン単位））。
internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}

internal sealed class MainForm : Form
{
    private const string ConfigKeyPath = @"SOFTWARE\JpkiCredProvider";

    private readonly Label _currentLabel = new() { AutoSize = true };
    private readonly TextBox _userBox = new() { Width = 260 };
    private readonly TextBox _passBox = new() { Width = 260, UseSystemPasswordChar = true };
    private readonly TextBox _confirmBox = new() { Width = 260, UseSystemPasswordChar = true };
    private readonly Button _saveButton = new() { Text = "保存", Width = 100, Height = 32 };
    private readonly Button _closeButton = new() { Text = "閉じる", Width = 100, Height = 32 };
    private readonly Label _status = new() { AutoSize = false, Width = 420, Height = 48 };

    public MainForm()
    {
        Text = "マイナンバーカードのサインイン設定";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        AutoScaleMode = AutoScaleMode.Font;
        ClientSize = new Size(460, 300);

        var y = 16;
        _currentLabel.Location = new Point(20, y); Controls.Add(_currentLabel); y += 34;

        AddRow("ユーザー名（ローカルアカウント）", _userBox, ref y);
        AddRow("パスワード", _passBox, ref y);
        AddRow("パスワード（確認）", _confirmBox, ref y);

        _status.Location = new Point(20, y + 6);
        _status.ForeColor = Color.DimGray;
        Controls.Add(_status);
        y += 60;

        _saveButton.Location = new Point(250, y);
        _closeButton.Location = new Point(360, y);
        _saveButton.Click += (_, _) => Save();
        _closeButton.Click += (_, _) => Close();
        Controls.Add(_saveButton);
        Controls.Add(_closeButton);
        AcceptButton = _saveButton;
        CancelButton = _closeButton;

        Load += (_, _) => LoadCurrent();
    }

    private void AddRow(string caption, TextBox box, ref int y)
    {
        var label = new Label { Text = caption, AutoSize = true, Location = new Point(20, y + 4) };
        box.Location = new Point(190, y);
        Controls.Add(label);
        Controls.Add(box);
        y += 36;
    }

    private void LoadCurrent()
    {
        using var key = Registry.LocalMachine.OpenSubKey(ConfigKeyPath);
        var user = key?.GetValue("UserName") as string;
        _userBox.Text = user ?? string.Empty;
        _currentLabel.Text = user is null
            ? "現在の設定：未設定"
            : $"現在の設定：{user}（パスワードは表示しません）";
    }

    private void Save()
    {
        var user = _userBox.Text.Trim();
        var pass = _passBox.Text;
        var confirm = _confirmBox.Text;

        if (user.Length == 0)
        {
            Show("ユーザー名を入力してください。");
            return;
        }
        if (pass.Length == 0)
        {
            Show("パスワードを入力してください（空のパスワードは使えません）。");
            return;
        }
        if (pass != confirm)
        {
            Show("パスワードが一致しません。何も保存していません。");
            return;
        }

        // 保存前に、Windows でそのアカウントに実際にサインインできるかを確認する
        if (!CanLogon(user, pass))
        {
            Show("ユーザー名またはパスワードが正しくありません（Windowsで確認できませんでした）。何も保存していません。");
            return;
        }

        try
        {
            SaveSecret(user, pass);
        }
        catch (Exception ex)
        {
            Show("保存に失敗しました: " + ex.Message);
            return;
        }

        _passBox.Clear();
        _confirmBox.Clear();
        LoadCurrent();
        Show("保存しました。次回のマイナンバーカードでのサインインから反映されます。");
    }

    private void Show(string message) => _status.Text = message;

    // ---- Windows でのサインイン確認 ----

    private const int LOGON32_LOGON_INTERACTIVE = 2;
    private const int LOGON32_PROVIDER_DEFAULT = 0;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LogonUser(string user, string? domain, string password, int logonType, int logonProvider,
        out IntPtr token);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static bool CanLogon(string user, string password)
    {
        // ローカルアカウントのみ対象（ドメインは "." で固定）
        if (LogonUser(user, ".", password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, out var token))
        {
            CloseHandle(token);
            return true;
        }
        return false;
    }

    // ---- 保存（SetSecret と同じ形式・権限） ----

    private static void SaveSecret(string user, string password)
    {
        // DPAPI（マシン単位）で暗号化。中身は UTF-16LE（C++ 側の読み出しと一致させる）
        var plain = Encoding.Unicode.GetBytes(password);
        byte[] secret;
        try
        {
            secret = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        // キーの権限を変更するため、FullControl（権限の変更を含む）で開く
        Registry.LocalMachine.CreateSubKey(ConfigKeyPath)?.Dispose();
        using var key = Registry.LocalMachine.OpenSubKey(ConfigKeyPath,
            RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.FullControl);
        if (key is null) throw new InvalidOperationException("設定キーを開けませんでした。");
        key.SetValue("Domain", ".", RegistryValueKind.String);
        key.SetValue("UserName", user, RegistryValueKind.String);
        key.SetValue("Secret", secret, RegistryValueKind.Binary);

        // キーの権限を SYSTEM と Administrators のみに制限する（継承を切る）
        var security = new RegistrySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const InheritanceFlags flags = InheritanceFlags.ContainerInherit;
        security.AddAccessRule(new RegistryAccessRule(system, RegistryRights.FullControl, flags,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new RegistryAccessRule(admins, RegistryRights.FullControl, flags,
            PropagationFlags.None, AccessControlType.Allow));
        key.SetAccessControl(security);
    }
}
