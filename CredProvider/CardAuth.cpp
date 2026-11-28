#include "CardAuth.h"

#include <winscard.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "winscard.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace JpkiAuth
{
    namespace
    {
        using Bytes = std::vector<BYTE>;

        // SHA-256 の DigestInfo プレフィックス（PKCS#1 v1.5）
        const BYTE kSha256DigestInfoPrefix[] = {
            0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        };

        Outcome Make(Result r, const wchar_t* detail = L"", int remaining = -1)
        {
            Outcome o;
            o.result = r;
            o.detail = detail;
            o.remainingTries = remaining;
            return o;
        }

        // SCard の戻り値を、利用者に分かりやすい結果に変換する
        Outcome FromScardError(LONG rc, const wchar_t* where)
        {
            wchar_t d[96];
            swprintf_s(d, L"%ls 0x%08lX", where, static_cast<unsigned long>(rc));
            switch (rc)
            {
            case SCARD_E_NO_READERS_AVAILABLE:
            case SCARD_E_READER_UNAVAILABLE:
                return Make(Result::NoReader, d);
            case SCARD_E_NO_SMARTCARD:
            case SCARD_W_REMOVED_CARD:
                return Make(Result::NoCard, d);
            case SCARD_E_NO_SERVICE:
            case SCARD_E_SERVICE_STOPPED:
                return Make(Result::ServiceUnavailable, d);
            default:
                return Make(Result::CommFailed, d);
            }
        }

        // APDU 送信。成功なら true。失敗時は rc に SCard のエラーが入る
        bool Transmit(SCARDHANDLE card, DWORD proto, const Bytes& cmd, Bytes& data, WORD& sw, LONG& rc)
        {
            const SCARD_IO_REQUEST* pci = (proto == SCARD_PROTOCOL_T1) ? SCARD_PCI_T1 : SCARD_PCI_T0;
            BYTE buf[512];
            DWORD len = sizeof(buf);
            rc = SCardTransmit(card, pci, cmd.data(), static_cast<DWORD>(cmd.size()), nullptr, buf, &len);
            if (rc != SCARD_S_SUCCESS) return false;
            if (len < 2) { rc = SCARD_E_UNEXPECTED; return false; }
            sw = static_cast<WORD>((buf[len - 2] << 8) | buf[len - 1]);
            data.assign(buf, buf + (len - 2));
            return true;
        }

        // 指定EFの全内容（DER証明書）を読み出す
        bool ReadEf(SCARDHANDLE card, DWORD proto, WORD fid, Bytes& out, LONG& rc)
        {
            Bytes data;
            WORD sw = 0;
            Bytes sel = { 0x00, 0xA4, 0x02, 0x0C, 0x02, static_cast<BYTE>(fid >> 8), static_cast<BYTE>(fid & 0xFF) };
            if (!Transmit(card, proto, sel, data, sw, rc) || sw != 0x9000) return false;

            out.clear();
            size_t offset = 0;
            long needed = -1;
            while (true)
            {
                Bytes rd = { 0x00, 0xB0, static_cast<BYTE>(offset >> 8), static_cast<BYTE>(offset & 0xFF), 0xE0 };
                if (!Transmit(card, proto, rd, data, sw, rc)) return false;
                if (sw == 0x6282 || sw == 0x6B00 || data.empty()) break;
                if (sw != 0x9000) return false;

                out.insert(out.end(), data.begin(), data.end());
                offset += data.size();

                if (needed < 0 && out.size() >= 2 && out[0] == 0x30)
                {
                    BYTE lenByte = out[1];
                    if ((lenByte & 0x80) == 0)
                    {
                        needed = 2 + lenByte;
                    }
                    else
                    {
                        size_t n = lenByte & 0x7F;
                        if (out.size() < 2 + n) continue;
                        size_t len = 0;
                        for (size_t i = 0; i < n; ++i) len = (len << 8) | out[2 + i];
                        needed = static_cast<long>(2 + n + len);
                    }
                }
                if (needed >= 0 && out.size() >= static_cast<size_t>(needed)) break;
                if (out.size() > 8192) break;
            }
            return !out.empty();
        }

        // 証明書の RSA 公開鍵で、PKCS#1 v1.5（SHA-256）の署名を検証する
        bool VerifyWithCertificate(const Bytes& der, const Bytes& hash, const Bytes& signature)
        {
            PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), static_cast<DWORD>(der.size()));
            if (!cert) return false;

            bool ok = false;
            BYTE* rsaBlob = nullptr;
            DWORD rsaBlobLen = 0;
            BCRYPT_ALG_HANDLE alg = nullptr;
            BCRYPT_KEY_HANDLE key = nullptr;
            BYTE* keyBlob = nullptr;

            do
            {
                const CERT_PUBLIC_KEY_INFO& spki = cert->pCertInfo->SubjectPublicKeyInfo;

                // RSA_CSP_PUBLICKEYBLOB: BLOBHEADER(8) + RSAPUBKEY(12) + modulus(リトルエンディアン)
                if (!CryptDecodeObjectEx(X509_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB,
                    spki.PublicKey.pbData, spki.PublicKey.cbData, CRYPT_DECODE_ALLOC_FLAG,
                    nullptr, &rsaBlob, &rsaBlobLen))
                    break;

                DWORD bitLen = *reinterpret_cast<DWORD*>(rsaBlob + 12);
                DWORD pubExp = *reinterpret_cast<DWORD*>(rsaBlob + 16);
                DWORD modLen = bitLen / 8;
                BYTE* modLE = rsaBlob + 20;

                // 指数を最小長のビッグエンディアンにする
                Bytes exp;
                for (int i = 3; i >= 0; --i)
                {
                    BYTE b = static_cast<BYTE>((pubExp >> (i * 8)) & 0xFF);
                    if (exp.empty() && b == 0) continue;
                    exp.push_back(b);
                }

                // BCRYPT_RSAPUBLIC_BLOB: ヘッダー + 指数(BE) + 法(BE)
                BCRYPT_RSAKEY_BLOB hdr = {};
                hdr.Magic = BCRYPT_RSAPUBLIC_MAGIC;
                hdr.BitLength = bitLen;
                hdr.cbPublicExp = static_cast<ULONG>(exp.size());
                hdr.cbModulus = modLen;
                ULONG keyBlobLen = sizeof(hdr) + hdr.cbPublicExp + hdr.cbModulus;
                keyBlob = static_cast<BYTE*>(LocalAlloc(LMEM_FIXED, keyBlobLen));
                if (!keyBlob) break;
                std::memcpy(keyBlob, &hdr, sizeof(hdr));
                std::memcpy(keyBlob + sizeof(hdr), exp.data(), exp.size());
                BYTE* modBE = keyBlob + sizeof(hdr) + exp.size();
                for (DWORD i = 0; i < modLen; ++i) modBE[i] = modLE[modLen - 1 - i];

                if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) != 0) break;
                if (BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, keyBlob, keyBlobLen, 0) != 0) break;

                BCRYPT_PKCS1_PADDING_INFO pad = {};
                pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
                ok = BCryptVerifySignature(key, &pad, const_cast<PUCHAR>(hash.data()), static_cast<ULONG>(hash.size()),
                    const_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), BCRYPT_PAD_PKCS1) == 0;
            } while (false);

            if (key) BCryptDestroyKey(key);
            if (alg) BCryptCloseAlgorithmProvider(alg, 0);
            if (keyBlob) LocalFree(keyBlob);
            if (rsaBlob) LocalFree(rsaBlob);
            CertFreeCertificateContext(cert);
            return ok;
        }

        bool Sha256(const Bytes& input, Bytes& out)
        {
            BCRYPT_ALG_HANDLE alg = nullptr;
            if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
            out.assign(32, 0);
            NTSTATUS st = BCryptHash(alg, nullptr, 0, const_cast<PUCHAR>(input.data()), static_cast<ULONG>(input.size()),
                out.data(), 32);
            BCryptCloseAlgorithmProvider(alg, 0);
            return st == 0;
        }

        // スマートカードサービス（SCardSvr）を起動し、Running になるまで待つ（最大約10秒）
        bool StartSmartCardService()
        {
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (!scm) return false;
            bool running = false;
            SC_HANDLE svc = OpenServiceW(scm, L"SCardSvr", SERVICE_START | SERVICE_QUERY_STATUS);
            if (svc)
            {
                if (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
                {
                    SERVICE_STATUS st = {};
                    for (int i = 0; i < 40; ++i)
                    {
                        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) { running = true; break; }
                        Sleep(250);
                    }
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
            return running;
        }

        // スマートカードサービスへ接続する。失敗したらサービスを起動して再試行する。
        // ログイン画面（SYSTEM）ではシステム範囲が必要なため、ユーザー範囲とシステム範囲の両方を試す。
        LONG EstablishContextWithRetry(SCARDCONTEXT* ctx, std::wstring& diag)
        {
            LONG rcUser = SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, ctx);
            if (rcUser == SCARD_S_SUCCESS) return rcUser;
            LONG rcSys = SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, ctx);
            if (rcSys == SCARD_S_SUCCESS) return rcSys;

            bool started = StartSmartCardService();
            if (started)
            {
                rcUser = SCardEstablishContext(SCARD_SCOPE_USER, nullptr, nullptr, ctx);
                if (rcUser == SCARD_S_SUCCESS) return rcUser;
                rcSys = SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, ctx);
                if (rcSys == SCARD_S_SUCCESS) return rcSys;
            }

            wchar_t d[160];
            swprintf_s(d, L"USER=0x%08lX SYSTEM=0x%08lX started=%d",
                static_cast<unsigned long>(rcUser), static_cast<unsigned long>(rcSys), started ? 1 : 0);
            diag = d;
            return rcSys;
        }

        bool IsValidPin(const std::string& pin)
        {
            if (pin.size() != 4) return false;
            for (char c : pin)
                if (c < '0' || c > '9') return false;
            return true;
        }
    }

    Outcome Authenticate(const std::string& pin)
    {
        // スマートカードサービスへの接続。ログイン画面（SYSTEM）ではシステム範囲が必要なので、順に試す
        SCARDCONTEXT ctx = 0;
        std::wstring diag;
        LONG rc = EstablishContextWithRetry(&ctx, diag);
        if (rc != SCARD_S_SUCCESS)
        {
            Outcome o = FromScardError(rc, L"SCardEstablishContext");
            o.detail = diag;
            return o;
        }

        Outcome result = Make(Result::Error, L"not run");

        // リーダー一覧
        DWORD readersLen = SCARD_AUTOALLOCATE;
        LPWSTR readers = nullptr;
        rc = SCardListReadersW(ctx, nullptr, reinterpret_cast<LPWSTR>(&readers), &readersLen);
        if (rc != SCARD_S_SUCCESS || !readers || !*readers)
        {
            if (readers) SCardFreeMemory(ctx, readers);
            SCardReleaseContext(ctx);
            return rc == SCARD_S_SUCCESS || rc == SCARD_E_NO_READERS_AVAILABLE
                ? Make(Result::NoReader, L"no reader")
                : FromScardError(rc, L"SCardListReaders");
        }
        std::wstring readerName = readers;
        SCardFreeMemory(ctx, readers);

        // カードへの接続
        SCARDHANDLE card = 0;
        DWORD proto = 0;
        rc = SCardConnectW(ctx, readerName.c_str(), SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &card, &proto);
        if (rc != SCARD_S_SUCCESS)
        {
            SCardReleaseContext(ctx);
            return FromScardError(rc, L"SCardConnect");
        }

        do
        {
            Bytes data;
            WORD sw = 0;

            // 暗証番号の形式（カードへは何も送らずに確認する）
            if (!IsValidPin(pin))
            {
                result = Make(Result::PinFormat, L"pin format");
                break;
            }

            // 1) JPKI AP 選択（違うカードならここで失敗する）
            Bytes apSel = { 0x00, 0xA4, 0x04, 0x0C, 0x0A, 0xD3, 0x92, 0xF0, 0x00, 0x26, 0x01, 0x00, 0x00, 0x00, 0x01 };
            if (!Transmit(card, proto, apSel, data, sw, rc))
            {
                result = FromScardError(rc, L"AP SELECT");
                break;
            }
            if (sw != 0x9000)
            {
                result = Make(Result::NotJpkiCard, L"AP SELECT");
                break;
            }

            // 2) 利用者証明用PIN EF（0x0018）を選択し、VERIFY を1回だけ送る（ASCII 4バイト、パディングなし）
            Bytes pinSel = { 0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x18 };
            if (!Transmit(card, proto, pinSel, data, sw, rc) || sw != 0x9000)
            {
                result = FromScardError(rc, L"PIN EF SELECT");
                if (result.result == Result::CommFailed) result.detail = L"PIN EF SELECT";
                break;
            }
            Bytes verify = { 0x00, 0x20, 0x00, 0x80, 0x04 };
            verify.insert(verify.end(), pin.begin(), pin.end());
            if (!Transmit(card, proto, verify, data, sw, rc))
            {
                result = FromScardError(rc, L"VERIFY");
                break;
            }
            if ((sw & 0xFFF0) == 0x63C0)
            {
                result = Make(Result::PinWrong, L"VERIFY", sw & 0x0F);
                break;
            }
            if (sw == 0x6983)
            {
                result = Make(Result::PinLocked, L"VERIFY");
                break;
            }
            if (sw != 0x9000)
            {
                wchar_t d[32];
                swprintf_s(d, L"VERIFY SW=%04X", sw);
                result = Make(Result::Error, d);
                break;
            }

            // 3) チャレンジ（32バイトの乱数）の SHA-256 を DigestInfo にする
            Bytes challenge(32);
            if (BCryptGenRandom(nullptr, challenge.data(), 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            {
                result = Make(Result::Error, L"random");
                break;
            }
            Bytes hash;
            if (!Sha256(challenge, hash))
            {
                result = Make(Result::Error, L"sha256");
                break;
            }
            Bytes digestInfo(std::begin(kSha256DigestInfoPrefix), std::end(kSha256DigestInfoPrefix));
            digestInfo.insert(digestInfo.end(), hash.begin(), hash.end());

            // 4) 秘密鍵EF（0x0017）を選択し、署名（80 2A 00 80、Le=00）
            Bytes keySel = { 0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x17 };
            if (!Transmit(card, proto, keySel, data, sw, rc) || sw != 0x9000)
            {
                result = Make(Result::SignFailed, L"KEY EF SELECT");
                break;
            }
            Bytes sign = { 0x80, 0x2A, 0x00, 0x80, static_cast<BYTE>(digestInfo.size()) };
            sign.insert(sign.end(), digestInfo.begin(), digestInfo.end());
            sign.push_back(0x00);
            Bytes signature;
            if (!Transmit(card, proto, sign, signature, sw, rc) || sw != 0x9000)
            {
                result = Make(Result::SignFailed, L"PSO");
                break;
            }

            // 5) 証明書（0x000A）を読み、公開鍵で検証
            Bytes der;
            if (!ReadEf(card, proto, 0x000A, der, rc))
            {
                result = Make(Result::CertFailed, L"cert read");
                break;
            }
            if (!VerifyWithCertificate(der, hash, signature))
            {
                result = Make(Result::VerifyFailed, L"verify");
                break;
            }

            result = Make(Result::Ok, L"ok");
        } while (false);

        SCardDisconnect(card, SCARD_LEAVE_CARD);
        SCardReleaseContext(ctx);
        return result;
    }
}
