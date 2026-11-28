# マイナンバーカードでWindowsにサインインする（Credential Provider）

マイナンバーカードの利用者証明用電子証明書と暗証番号で、Windows 11 のサインイン画面を解除するための試作です。
パスワードでのサインインは残るため、このプロバイダーが失敗しても通常どおりサインインできます。

> 注意: ログイン処理の誤りでPCに入れなくなるおそれがあります。必ず復元ポイントを作成してから試し、
> 回復手段（セーフモードからの登録解除）を確認してください。

## 構成

| フォルダ | 内容 |
|---|---|
| `CredProvider/` | サインイン画面に出すプロバイダー（C++のDLL）と、パスワード保存ツール（SetSecret） |
| `SecretManager/` | 保存済みのユーザー名・パスワードを変更するGUI（C# / WinForms、管理者で実行） |
| `tools/` | カードの動作確認用の小さなプログラム（残り回数の確認、読み出し、署名の確認など） |

## 仕組み

1. 暗証番号を入力する
2. カードの利用者証明用の鍵で、チャレンジに署名させる（PIN照合 → 署名 → 証明書で検証）
3. 検証に成功した場合のみ、保存されたWindowsパスワードを復号して、サインインに渡す

パスワードは、マシン単位のDPAPIで暗号化して、HKLM（SYSTEM と 管理者のみ読める権限）に保存します。
保存前に、入力されたユーザー名とパスワードでWindowsにサインインできるかを確認します。

## ビルド

Visual Studio Build Tools（C++ ワークロード）と .NET 10 SDK が必要です。

```powershell
# CredProvider（DLL と SetSecret）: 「x64 Native Tools Command Prompt for VS」で実行
cd CredProvider
cl /nologo /utf-8 /EHsc /LD /DUNICODE /D_UNICODE CredProvider.cpp CardAuth.cpp /Fe:JpkiCredProvider.dll /link /DEF:CredProvider.def winscard.lib bcrypt.lib crypt32.lib advapi32.lib ole32.lib credui.lib secur32.lib
cl /nologo /utf-8 /EHsc /DUNICODE /D_UNICODE SetSecret.cpp /Fe:SetSecret.exe /link advapi32.lib crypt32.lib

# SecretManager（管理者権限で実行されるGUI）
cd ..\SecretManager
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

## 導入手順（管理者）

1. 復元ポイントを作成する
2. DLL と SecretManager.exe を `C:\ProgramData\JpkiCredProvider` などの恒久的な場所に置く
3. SecretManager.exe を管理者として実行し、サインインに使うローカルアカウントのユーザー名とパスワードを保存する
4. 管理者のコマンドプロンプトで `regsvr32 C:\ProgramData\JpkiCredProvider\JpkiCredProvider.dll` を実行する
5. サインアウトして、カードと暗証番号でサインインを試す

## 回復（登録の解除）

ログインできなくなった場合は、セーフモードで起動し、管理者のコマンドプロンプトで次を実行します。

```
regsvr32 /u C:\ProgramData\JpkiCredProvider\JpkiCredProvider.dll
```

## 注意

- 暗証番号は保存しません。入力のたびに、カードで照合します。
- 暗証番号を誤ると、カードの試行回数が減ります。残りが少ないときは、市区町村の窓口で確認してください。
- このツールは個人の利用を想定した試作です。利用は自己責任で、十分に検証してから使ってください。
