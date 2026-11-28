// サインインに使う Windows アカウントのパスワードを、マシン単位の DPAPI で暗号化して HKLM に保存する設定ツール。
// 管理者として一度だけ実行する。保存先のキーは SYSTEM と管理者だけが読める権限にする。
// 注意: DPAPI のマシン単位暗号化は、同じPCの他ユーザーでも復号できるため、キーの権限制限が必須。

#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <conio.h>
#include <clocale>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

static const wchar_t kConfigKey[] = L"SOFTWARE\\JpkiCredProvider";

static bool IsElevated()
{
    BOOL elevated = FALSE;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        TOKEN_ELEVATION te = {};
        DWORD size = sizeof(te);
        if (GetTokenInformation(token, TokenElevation, &te, size, &size)) elevated = te.TokenIsElevated != 0;
        CloseHandle(token);
    }
    return elevated != FALSE;
}

// 入力を画面に出さずに読む（Enterで確定）
static std::wstring ReadMasked(const wchar_t* prompt)
{
    std::wprintf(L"%ls", prompt);
    std::wstring s;
    while (true)
    {
        wint_t ch = _getwch();
        if (ch == L'\r' || ch == L'\n') break;
        if (ch == L'\b')
        {
            if (!s.empty()) s.pop_back();
            continue;
        }
        if (ch >= 0x20) s.push_back(static_cast<wchar_t>(ch));
    }
    std::wprintf(L"\n");
    return s;
}

static bool SetRestrictedAcl(HKEY key)
{
    // SYSTEM と Administrators のみフルアクセス（継承なし）
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
        SDDL_REVISION_1, &sd, nullptr))
        return false;
    LONG rc = RegSetKeySecurity(key, DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return rc == ERROR_SUCCESS;
}

int wmain()
{
    // 日本語の表示が「?」にならないよう、コンソールと文字変換をUTF-8にする
    SetConsoleOutputCP(CP_UTF8);
    setlocale(LC_ALL, ".UTF-8");

    if (!IsElevated())
    {
        std::wprintf(L"管理者として実行してください（右クリック→管理者として実行）。\n");
        return 1;
    }

    std::wstring user = ReadMasked(L"Windowsアカウント名（例: user）: ");
    if (user.empty()) { std::wprintf(L"アカウント名が空です。\n"); return 1; }
    std::wstring password = ReadMasked(L"そのアカウントのパスワード: ");
    std::wstring confirm = ReadMasked(L"もう一度入力: ");
    if (password != confirm)
    {
        SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        SecureZeroMemory(&confirm[0], confirm.size() * sizeof(wchar_t));
        std::wprintf(L"一致しません。何も保存していません。\n");
        return 1;
    }
    SecureZeroMemory(&confirm[0], confirm.size() * sizeof(wchar_t));

    // DPAPI（マシン単位）で暗号化
    std::vector<BYTE> plain(reinterpret_cast<const BYTE*>(password.data()),
        reinterpret_cast<const BYTE*>(password.data()) + password.size() * sizeof(wchar_t));
    SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));

    DATA_BLOB in = { static_cast<DWORD>(plain.size()), plain.data() };
    DATA_BLOB out = { 0, nullptr };
    BOOL ok = CryptProtectData(&in, L"JpkiCredProvider", nullptr, nullptr, nullptr,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out);
    SecureZeroMemory(plain.data(), plain.size());
    if (!ok)
    {
        std::wprintf(L"暗号化に失敗しました（%lu）。\n", GetLastError());
        return 1;
    }

    HKEY key = nullptr;
    // KEY_ALL_ACCESS には WRITE_DAC（権限の変更）が含まれる。キーの権限を設定するために必要
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kConfigKey, 0, nullptr, 0,
        KEY_ALL_ACCESS, nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS)
    {
        LocalFree(out.pbData);
        std::wprintf(L"レジストリを開けません（%ld）。\n", rc);
        return 1;
    }

    if (!SetRestrictedAcl(key))
    {
        DWORD err = GetLastError();
        RegCloseKey(key);
        LocalFree(out.pbData);
        std::wprintf(L"キーの権限を設定できないため、保存を中止しました（エラー %lu）。\n", err);
        return 1;
    }

    // ドメイン（ローカルアカウントは "."）、ユーザー名、暗号化済みパスワードを保存
    RegSetValueExW(key, L"Domain", 0, REG_SZ, reinterpret_cast<const BYTE*>(L"."),
        static_cast<DWORD>(2 * sizeof(wchar_t)));
    RegSetValueExW(key, L"UserName", 0, REG_SZ, reinterpret_cast<const BYTE*>(user.c_str()),
        static_cast<DWORD>((user.size() + 1) * sizeof(wchar_t)));
    rc = RegSetValueExW(key, L"Secret", 0, REG_BINARY, out.pbData, out.cbData);

    RegCloseKey(key);
    LocalFree(out.pbData);

    if (rc != ERROR_SUCCESS)
    {
        std::wprintf(L"保存に失敗しました（%ld）。\n", rc);
        return 1;
    }
    std::wprintf(L"保存しました（HKLM\\%ls、管理者とSYSTEMのみ読めます）。\n", kConfigKey);
    return 0;
}
