// CardAuth の動作確認用（1回だけ認証を行う）。PINはユーザーが入力し、画面には * を表示する。
#include "CardAuth.h"

#include <windows.h>
#include <conio.h>
#include <cstdio>
#include <string>

int main()
{
    // 日本語を文字化けなく表示するため、コンソールをUTF-8にする
    SetConsoleOutputCP(CP_UTF8);

    std::printf("利用者証明用PIN（4桁・半角）を入力してEnter: ");
    std::string pin;
    while (true)
    {
        int ch = _getch();
        if (ch == '\r' || ch == '\n') break;
        if (ch == '\b')
        {
            if (!pin.empty()) pin.pop_back();
            continue;
        }
        if (ch >= '0' && ch <= '9' && pin.size() < 4) pin.push_back(static_cast<char>(ch));
    }
    std::printf("\n");

    JpkiAuth::Outcome o = JpkiAuth::Authenticate(pin);
    pin.assign(pin.size(), '0'); // メモリ上のPINを消す

    switch (o.result)
    {
    case JpkiAuth::Result::Ok:
        std::printf("認証成功\n");
        return 0;
    case JpkiAuth::Result::PinWrong:
        std::printf("PIN不一致（残り試行回数: %d）。ここで止めます。\n", o.remainingTries);
        return 1;
    case JpkiAuth::Result::PinLocked:
        std::printf("PINがロックされています。\n");
        return 1;
    case JpkiAuth::Result::PinFormat:
        std::printf("PIN形式が不正です（何も送っていません）。\n");
        return 1;
    default:
        std::printf("失敗: %d（%ls）\n", static_cast<int>(o.result), o.detail.c_str());
        return 1;
    }
}
