#pragma once

// 公的個人認証（JPKI）の利用者証明用PIN照合・署名・検証を行う認証部品。
// PINは呼び出し元が渡す（ASCII 4桁）。この部品は保存も表示もしない。

#include <windows.h>
#include <string>

namespace JpkiAuth
{
    enum class Result
    {
        Ok,               // 認証成功
        ServiceUnavailable, // スマートカードサービスに接続できない
        NoReader,         // カードリーダーが接続されていない
        NoCard,           // リーダーにカードが置かれていない（途中で抜けた場合も含む）
        CommFailed,       // カードとの通信に失敗（応答なし・電源断など）
        NotJpkiCard,      // 公的個人認証のアプリケーションがないカード
        PinFormat,        // 暗証番号が4桁の数字でない（何も送っていない）
        PinWrong,         // 暗証番号の誤り（残り回数は remainingTries）
        PinLocked,        // 暗証番号がロックされている
        CertFailed,       // 証明書の読み出しに失敗
        SignFailed,       // 署名に失敗
        VerifyFailed,     // 署名が証明書の公開鍵で検証できない
        Error             // その他
    };

    struct Outcome
    {
        Result result = Result::Error;
        int remainingTries = -1;   // PinWrong のときだけ有効
        std::wstring detail;       // 原因の切り分け用の短い英数字（利用者には見せるのを最小限にする）
    };

    // 手順: リーダー・カードの確認 → 暗証番号の形式確認 → JPKI AP選択 → PIN EF選択 → VERIFY
    //       → 秘密鍵EF選択 → 署名（80 2A 00 80） → 証明書EF読み出し → 検証
    Outcome Authenticate(const std::string& pin);
}
