; マイナンバーカードサインイン（Credential Provider）のインストーラー
; ビルド: build-installer.ps1 を実行すると、stage フォルダの成果物からこの設定でセットアップを作成します。

#define AppName "マイナンバーカードでサインイン"
#define AppVersion "1.0.0"
#define AppPublisher "JpkiCredProvider"

[Setup]
AppId={{B3F1C2D4-5E6F-4A7B-8C9D-0E1F2A3B4C5D}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf64}\JpkiCredProvider
DefaultGroupName=JpkiCredProvider
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=JpkiCredProviderSetup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\SecretManager.exe

[Languages]
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"

[Files]
; Credential Provider（DLL）。regserver により、インストール時に登録、アンインストール時に登録解除される
Source: "stage\JpkiCredProvider.dll"; DestDir: "{app}"; Flags: ignoreversion regserver
; 保存するユーザー名・パスワードの設定GUI（管理者として実行される）
Source: "stage\SecretManager.exe"; DestDir: "{app}"; Flags: ignoreversion
; スタートメニューのショートカットに「管理者として実行」を設定するスクリプト
Source: "set-runas.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
; スタートメニュー（JpkiCredProviderフォルダ内）
Name: "{group}\マイナンバーカードのサインイン設定"; Filename: "{app}\SecretManager.exe"
Name: "{group}\アンインストール"; Filename: "{uninstallexe}"
; すべてのアプリの直下（フォルダを開かずに見つけられる）
Name: "{commonprograms}\マイナンバーカードでサインイン アンインストール"; Filename: "{uninstallexe}"
; デスクトップ（すべてのユーザー）
Name: "{commondesktop}\マイナンバーカードのサインイン設定"; Filename: "{app}\SecretManager.exe"
Name: "{commondesktop}\マイナンバーカードでサインイン アンインストール"; Filename: "{uninstallexe}"

[Run]
; ショートカットを「管理者として実行」に設定する（設定画面は管理者権限が必要なため）
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\set-runas.ps1"" -ShortcutPath ""{group}\マイナンバーカードのサインイン設定.lnk"""; Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\set-runas.ps1"" -ShortcutPath ""{commondesktop}\マイナンバーカードのサインイン設定.lnk"""; Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\set-runas.ps1"" -ShortcutPath ""{commondesktop}\マイナンバーカードでサインイン アンインストール.lnk"""; Flags: runhidden waituntilterminated
Filename: "{app}\SecretManager.exe"; Description: "サインインに使うユーザー名とパスワードを設定する"; Flags: postinstall nowait skipifsilent

[Registry]
; アンインストール時に、保存された設定（ユーザー名・暗号化したパスワード）を削除する
Root: HKLM; Subkey: "SOFTWARE\JpkiCredProvider"; Flags: uninsdeletekey

[Code]
// インストール前に、復元ポイントの作成を確認する
function InitializeSetup(): Boolean;
begin
  Result := MsgBox(
    'インストールの前に、システムの復元ポイントを作成することをお勧めします。' + #13#10 +
    '（スタートメニュー → 「復元ポイントの作成」）' + #13#10#13#10 +
    '復元ポイントを作成しましたか？',
    mbConfirmation, MB_YESNO) = IDYES;
  if not Result then
    MsgBox('復元ポイントを作成してから、もう一度インストールしてください。', mbInformation, MB_OK);
end;
