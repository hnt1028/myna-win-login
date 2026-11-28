// JPKI（マイナンバーカード）認証で Windows にサインインする Credential Provider。
// - 暗証番号を入力し、CardAuth で利用者証明用の認証（PIN照合・署名・検証）を行う。
// - 成功した場合のみ、HKLM に DPAPI（マシン単位）で保存された Windows パスワードを復号し、サインインに渡す。
// - 既定のパスワードサインインは残る（このプロバイダが失敗してもログインできる）。

#include <windows.h>
#include <unknwn.h>
#include <credentialprovider.h>
#include <wincred.h>
#include <wincrypt.h>
#include <ntsecapi.h>
#include <new>
#include <string>
#include <vector>

#include "CardAuth.h"

#pragma comment(lib, "credui.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "shlwapi.lib")

// プロバイダの CLSID（登録・識別用。変更すると既存の登録と食い違うので固定する）
static const GUID CLSID_JpkiCredentialProvider =
{ 0x6a2f5e3b, 0x4c1d, 0x4b8e, { 0x9f, 0x7a, 0x2d, 0x3c, 0x5b, 0x1e, 0x0a, 0x11 } };

static const wchar_t kProviderName[] = L"マイナンバーカードでサインイン";
static const wchar_t kConfigKey[] = L"SOFTWARE\\JpkiCredProvider";
static const wchar_t kClsidKeyPath[] = L"CLSID\\{6A2F5E3B-4C1D-4B8E-9F7A-2D3C5B1E0A11}";
static const wchar_t kProviderKeyPath[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{6A2F5E3B-4C1D-4B8E-9F7A-2D3C5B1E0A11}";

// フィールド（画面の欄）の ID
enum FieldId
{
    FID_LABEL = 0,
    FID_PIN = 1,
    FID_SUBMIT = 2,
    FID_COUNT = 3
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_fieldDescriptors[FID_COUNT] =
{
    { FID_LABEL,  CPFT_LARGE_TEXT,    const_cast<wchar_t*>(kProviderName) },
    { FID_PIN,    CPFT_PASSWORD_TEXT, const_cast<wchar_t*>(L"利用者証明用暗証番号（4桁）") },
    { FID_SUBMIT, CPFT_SUBMIT_BUTTON, const_cast<wchar_t*>(L"サインイン") },
};

static LONG g_dllRefs = 0;

// ---- 文字列ヘルパー ----

static HRESULT AllocString(const wchar_t* text, PWSTR* out)
{
    size_t bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    *out = static_cast<PWSTR>(CoTaskMemAlloc(bytes));
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, text, bytes);
    return S_OK;
}

// ---- 利用者向けの文言 ----

// 認証結果から、画面に出す文言を作る
static std::wstring MessageFor(const JpkiAuth::Outcome& o)
{
    using R = JpkiAuth::Result;
    switch (o.result)
    {
    case R::ServiceUnavailable:
        return L"スマートカードサービスに接続できません。Smart Card サービスが動いているか確認してください。（" + o.detail + L"）";
    case R::NoReader:
        return L"カードリーダーが接続されていません。PaSoRi を USB に接続してください。";
    case R::NoCard:
        return L"マイナンバーカードをリーダーに置いてください。";
    case R::CommFailed:
        return L"カードと通信できませんでした。カードを置き直して、もう一度お試しください。";
    case R::NotJpkiCard:
        return L"公的個人認証に対応していないカードです。マイナンバーカードを置いてください。";
    case R::PinFormat:
        return L"暗証番号は4桁の数字で入力してください。";
    case R::PinWrong:
    {
        std::wstring msg = L"暗証番号が正しくありません。残り " + std::to_wstring(o.remainingTries) + L" 回です。";
        if (o.remainingTries == 1)
            msg += L" 次に間違えるとカードがロックされます。";
        return msg;
    }
    case R::PinLocked:
        return L"暗証番号がロックされています。市区町村の窓口で再設定してください。";
    default:
        return L"カードの認証に失敗しました。もう一度お試しください。（" + o.detail + L"）";
    }
}

// ---- 設定（HKLM）からユーザー名と暗号化済みパスワードを読む ----

enum class SecretStatus { Ok, Missing, Corrupt };

static SecretStatus ReadSecret(std::wstring& domain, std::wstring& user, std::vector<BYTE>& password)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kConfigKey, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return SecretStatus::Missing;

    SecretStatus status = SecretStatus::Corrupt;
    wchar_t buf[256];
    DWORD len = sizeof(buf);
    bool hasDomain = RegQueryValueExW(key, L"Domain", nullptr, nullptr, reinterpret_cast<LPBYTE>(buf), &len) == ERROR_SUCCESS;
    if (hasDomain) domain.assign(buf);
    len = sizeof(buf);
    bool hasUser = RegQueryValueExW(key, L"UserName", nullptr, nullptr, reinterpret_cast<LPBYTE>(buf), &len) == ERROR_SUCCESS;
    if (hasUser) user.assign(buf);

    DWORD blobLen = 0;
    bool hasSecret = RegQueryValueExW(key, L"Secret", nullptr, nullptr, nullptr, &blobLen) == ERROR_SUCCESS && blobLen > 0;
    if (!hasDomain || !hasUser || !hasSecret)
    {
        RegCloseKey(key);
        return SecretStatus::Missing;
    }

    std::vector<BYTE> blob(blobLen);
    if (RegQueryValueExW(key, L"Secret", nullptr, nullptr, blob.data(), &blobLen) == ERROR_SUCCESS)
    {
        DATA_BLOB in = { blobLen, blob.data() };
        DATA_BLOB out = { 0, nullptr };
        if (CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out) != FALSE)
        {
            password.assign(out.pbData, out.pbData + out.cbData);
            SecureZeroMemory(out.pbData, out.cbData);
            LocalFree(out.pbData);
            status = SecretStatus::Ok;
        }
    }
    SecureZeroMemory(blob.data(), blob.size());
    RegCloseKey(key);
    return status;
}

// ---- Negotiate 認証パッケージの ID ----

static bool GetNegotiatePackage(ULONG* packageId)
{
    HANDLE lsa = nullptr;
    if (LsaConnectUntrusted(&lsa) != 0) return false;
    LSA_STRING name;
    name.Buffer = const_cast<PCHAR>("Negotiate");
    name.Length = 9;
    name.MaximumLength = 10;
    ULONG id = 0;
    NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &name, &id);
    LsaDeregisterLogonProcess(lsa);
    if (st != 0) return false;
    *packageId = id;
    return true;
}

// ---- Credential（1つのタイル） ----

class JpkiCredential : public ICredentialProviderCredential
{
public:
    JpkiCredential() : m_ref(1), m_events(nullptr) {}

    // IUnknown
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential)
        {
            *ppv = static_cast<ICredentialProviderCredential*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override
    {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return r;
    }

    // ICredentialProviderCredential
    STDMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override
    {
        if (m_events) m_events->Release();
        m_events = pcpce;
        if (m_events) m_events->AddRef();
        return S_OK;
    }

    STDMETHODIMP UnAdvise() override
    {
        if (m_events) m_events->Release();
        m_events = nullptr;
        return S_OK;
    }

    STDMETHODIMP SetSelected(BOOL* pbAutoLogon) override
    {
        *pbAutoLogon = FALSE; // 自動サインインはしない（必ず暗証番号を入力させる）
        return S_OK;
    }

    STDMETHODIMP SetDeselected() override
    {
        // タイルを外したときだけ、入力された暗証番号を消す
        ClearPin();
        return S_OK;
    }

    STDMETHODIMP GetFieldState(DWORD fieldId, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override
    {
        if (fieldId >= FID_COUNT) return E_INVALIDARG;
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        *pcpfis = (fieldId == FID_PIN) ? CPFIS_FOCUSED : CPFIS_NONE;
        return S_OK;
    }

    STDMETHODIMP GetStringValue(DWORD fieldId, PWSTR* ppsz) override
    {
        switch (fieldId)
        {
        case FID_LABEL: return AllocString(kProviderName, ppsz);
        case FID_PIN:   return AllocString(L"", ppsz);
        case FID_SUBMIT: return AllocString(s_fieldDescriptors[FID_SUBMIT].pszLabel, ppsz);
        default: return E_INVALIDARG;
        }
    }

    STDMETHODIMP GetBitmapValue(DWORD, HBITMAP*) override { return E_NOTIMPL; }
    STDMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }

    STDMETHODIMP GetSubmitButtonValue(DWORD fieldId, DWORD* pdwAdjacentTo) override
    {
        if (fieldId != FID_SUBMIT) return E_INVALIDARG;
        *pdwAdjacentTo = FID_PIN; // 暗証番号欄の隣にボタンを置く
        return S_OK;
    }

    STDMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    STDMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }

    STDMETHODIMP SetStringValue(DWORD fieldId, LPCWSTR psz) override
    {
        if (fieldId == FID_PIN) m_pin = psz ? psz : L"";
        return S_OK;
    }

    STDMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    STDMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    STDMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    STDMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        *ppszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;

        // 1) 暗証番号を ASCII に変換して認証する（失敗しても m_pin は保持し、次の試行で再利用できるようにする）
        std::string pin = ToAsciiPin();
        JpkiAuth::Outcome outcome = JpkiAuth::Authenticate(pin);
        SecureZeroMemory(&pin[0], pin.size());

        if (outcome.result != JpkiAuth::Result::Ok)
        {
            SetStatus(ppszOptionalStatusText, pcpsiOptionalStatusIcon, MessageFor(outcome));
            return S_OK;
        }

        // 2) 認証に成功したので、暗証番号は消す
        ClearPin();

        // 3) 保存済みの Windows パスワードを復号
        std::wstring domain, user;
        std::vector<BYTE> password;
        switch (ReadSecret(domain, user, password))
        {
        case SecretStatus::Ok:
            break;
        case SecretStatus::Missing:
            SetStatus(ppszOptionalStatusText, pcpsiOptionalStatusIcon,
                L"サインイン情報が設定されていません。管理者に SetSecret の実行を依頼してください。");
            return S_OK;
        case SecretStatus::Corrupt:
            SetStatus(ppszOptionalStatusText, pcpsiOptionalStatusIcon,
                L"保存されたサインイン情報を読み取れません。SetSecret を再実行してください。");
            return S_OK;
        }
        std::wstring pwd(reinterpret_cast<wchar_t*>(password.data()), password.size() / sizeof(wchar_t));
        SecureZeroMemory(password.data(), password.size());

        // 4) サインイン情報をパック
        std::wstring qualifiedUser = domain + L"\\" + user;
        DWORD packedSize = 0;
        CredPackAuthenticationBufferW(0, const_cast<PWSTR>(qualifiedUser.c_str()), const_cast<PWSTR>(pwd.c_str()),
            nullptr, &packedSize);
        std::vector<BYTE> packed(packedSize);
        bool packedOk = packedSize > 0 && CredPackAuthenticationBufferW(0,
            const_cast<PWSTR>(qualifiedUser.c_str()), const_cast<PWSTR>(pwd.c_str()),
            packed.data(), &packedSize) != FALSE;
        if (!pwd.empty()) SecureZeroMemory(&pwd[0], pwd.size() * sizeof(wchar_t));

        ULONG authPackage = 0;
        if (!packedOk || !GetNegotiatePackage(&authPackage))
        {
            SecureZeroMemory(packed.data(), packed.size());
            SetStatus(ppszOptionalStatusText, pcpsiOptionalStatusIcon,
                L"サインイン情報の準備に失敗しました。");
            return S_OK;
        }

        BYTE* out = static_cast<BYTE*>(CoTaskMemAlloc(packed.size()));
        if (!out)
        {
            SecureZeroMemory(packed.data(), packed.size());
            return E_OUTOFMEMORY;
        }
        memcpy(out, packed.data(), packed.size());
        SecureZeroMemory(packed.data(), packed.size());

        pcpcs->clsidCredentialProvider = CLSID_JpkiCredentialProvider;
        pcpcs->rgbSerialization = out;
        pcpcs->cbSerialization = static_cast<ULONG>(packedSize);
        pcpcs->ulAuthenticationPackage = authPackage;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        return S_OK;
    }

    STDMETHODIMP ReportResult(NTSTATUS status, NTSTATUS subStatus, PWSTR* ppszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override
    {
        *ppszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        // Windows がサインインを拒否した場合（保存したパスワードが合わない等）は、その旨を表示する
        if (status != 0)
        {
            std::wstring msg = L"サインインできませんでした。保存されたパスワードが正しいか確認し、必要なら SetSecret で再設定してください。";
            SetStatus(ppszOptionalStatusText, pcpsiOptionalStatusIcon, msg);
        }
        (void)subStatus;
        return S_OK;
    }

private:
    // 入力された暗証番号を、ASCII 文字列として取り出す（全角などは含まれないようにする）
    std::string ToAsciiPin() const
    {
        std::string pin;
        for (wchar_t c : m_pin)
        {
            if (c < L'0' || c > L'9') return std::string(); // 数字以外が混じれば空（形式エラー）
            pin.push_back(static_cast<char>(c));
        }
        return pin;
    }

    void ClearPin()
    {
        if (!m_pin.empty()) SecureZeroMemory(&m_pin[0], m_pin.size() * sizeof(wchar_t));
        m_pin.clear();
    }

    static void SetStatus(PWSTR* ppsz, CREDENTIAL_PROVIDER_STATUS_ICON* icon, const std::wstring& text)
    {
        AllocString(text.c_str(), ppsz);
        *icon = CPSI_ERROR;
    }

    ~JpkiCredential()
    {
        ClearPin();
        if (m_events) m_events->Release();
    }

    LONG m_ref;
    ICredentialProviderCredentialEvents* m_events;
    std::wstring m_pin;
};

// ---- Provider（ICredentialProvider） ----

class JpkiProvider : public ICredentialProvider
{
public:
    JpkiProvider() : m_ref(1), m_usage(CPUS_INVALID) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider)
        {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override
    {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return r;
    }

    STDMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override
    {
        // サインイン（ログオン）とロック解除のみ対応
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
        m_usage = cpus;
        return S_OK;
    }

    STDMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }
    STDMETHODIMP Advise(ICredentialProviderEvents*, UINT_PTR) override { return S_OK; }
    STDMETHODIMP UnAdvise() override { return S_OK; }

    STDMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override
    {
        *pdwCount = FID_COUNT;
        return S_OK;
    }

    STDMETHODIMP GetFieldDescriptorAt(DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override
    {
        if (index >= FID_COUNT) return E_INVALIDARG;
        auto* fd = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!fd) return E_OUTOFMEMORY;
        *fd = s_fieldDescriptors[index];
        fd->pszLabel = nullptr;
        HRESULT hr = AllocString(s_fieldDescriptors[index].pszLabel, &fd->pszLabel);
        if (FAILED(hr))
        {
            CoTaskMemFree(fd);
            return hr;
        }
        *ppcpfd = fd;
        return S_OK;
    }

    STDMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override
    {
        *pdwCount = 1;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT; // 既定にはしない（パスワード欄が既定のまま）
        *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }

    STDMETHODIMP GetCredentialAt(DWORD index, ICredentialProviderCredential** ppcpc) override
    {
        if (index != 0) return E_INVALIDARG;
        auto* cred = new (std::nothrow) JpkiCredential();
        if (!cred) return E_OUTOFMEMORY;
        *ppcpc = cred; // 生成時の参照を渡す
        return S_OK;
    }

private:
    LONG m_ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_usage;
};

// ---- クラスファクトリと DLL エクスポート ----

class JpkiClassFactory : public IClassFactory
{
public:
    JpkiClassFactory() : m_ref(1) {}

    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (riid == IID_IUnknown || riid == IID_IClassFactory)
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override
    {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return r;
    }
    STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override
    {
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) JpkiProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    STDMETHODIMP LockServer(BOOL lock) override
    {
        if (lock) InterlockedIncrement(&g_dllRefs); else InterlockedDecrement(&g_dllRefs);
        return S_OK;
    }

private:
    LONG m_ref;
};

static HINSTANCE g_hInst = nullptr;

extern "C" BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) g_hInst = hinst;
    return TRUE;
}

// エクスポートは CredProvider.def で指定する
extern "C" HRESULT __stdcall DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (rclsid != CLSID_JpkiCredentialProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) JpkiClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

extern "C" HRESULT __stdcall DllCanUnloadNow()
{
    return g_dllRefs == 0 ? S_OK : S_FALSE;
}

static HRESULT SetRegString(HKEY root, const wchar_t* path, const wchar_t* name, const wchar_t* value)
{
    HKEY key = nullptr;
    LONG rc = RegCreateKeyExW(root, path, 0, nullptr, 0, KEY_WRITE, nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS) return HRESULT_FROM_WIN32(rc);
    rc = RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value),
        static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return HRESULT_FROM_WIN32(rc);
}

extern "C" HRESULT __stdcall DllRegisterServer()
{
    wchar_t modulePath[MAX_PATH];
    if (!GetModuleFileNameW(g_hInst, modulePath, MAX_PATH)) return HRESULT_FROM_WIN32(GetLastError());

    // CLSID\{...}\InprocServer32
    std::wstring inproc = std::wstring(kClsidKeyPath) + L"\\InprocServer32";
    HRESULT hr = SetRegString(HKEY_CLASSES_ROOT, kClsidKeyPath, nullptr, kProviderName);
    if (FAILED(hr)) return hr;
    hr = SetRegString(HKEY_CLASSES_ROOT, inproc.c_str(), nullptr, modulePath);
    if (FAILED(hr)) return hr;
    hr = SetRegString(HKEY_CLASSES_ROOT, inproc.c_str(), L"ThreadingModel", L"Apartment");
    if (FAILED(hr)) return hr;

    // Credential Providers に登録
    return SetRegString(HKEY_LOCAL_MACHINE, kProviderKeyPath, nullptr, kProviderName);
}

extern "C" HRESULT __stdcall DllUnregisterServer()
{
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kProviderKeyPath);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, kClsidKeyPath);
    return S_OK;
}
