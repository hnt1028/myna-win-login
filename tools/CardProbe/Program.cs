using System;
using System.Runtime.InteropServices;
using System.Text;

// PC/SC (winscard.dll) で接続中のリーダーを列挙し、カードがあれば ATR を表示する確認用プログラム
internal static class Program
{
    private const int SCARD_SCOPE_USER = 0;
    private const int SCARD_SHARE_SHARED = 2;
    private const int SCARD_PROTOCOL_T0 = 1;
    private const int SCARD_PROTOCOL_T1 = 2;
    private const int SCARD_STATE_PRESENT = 0x20;

    [DllImport("winscard.dll")]
    private static extern int SCardEstablishContext(int scope, IntPtr r1, IntPtr r2, out IntPtr context);

    [DllImport("winscard.dll")]
    private static extern int SCardReleaseContext(IntPtr context);

    [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
    private static extern int SCardListReadersW(IntPtr context, string groups, byte[] readers, ref int size);

    [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
    private static extern int SCardConnectW(IntPtr context, string reader, int shareMode, int preferredProtocols,
        out IntPtr card, out IntPtr activeProtocol);

    [DllImport("winscard.dll")]
    private static extern int SCardDisconnect(IntPtr card, int disposition);

    [DllImport("winscard.dll", CharSet = CharSet.Unicode)]
    private static extern int SCardStatusW(IntPtr card, StringBuilder readerName, ref int readerLen,
        out int state, out int protocol, byte[] atr, ref int atrLen);

    private static int Main()
    {
        int rc = SCardEstablishContext(SCARD_SCOPE_USER, IntPtr.Zero, IntPtr.Zero, out IntPtr ctx);
        if (rc != 0) { Console.WriteLine($"SCardEstablishContext 失敗: 0x{rc:X8}"); return 1; }

        try
        {
            int size = 0;
            rc = SCardListReadersW(ctx, null, null, ref size);
            if (rc != 0) { Console.WriteLine($"リーダー一覧の取得に失敗: 0x{rc:X8}"); return 1; }

            byte[] buf = new byte[size * 2];
            rc = SCardListReadersW(ctx, null, buf, ref size);
            if (rc != 0) { Console.WriteLine($"リーダー一覧の取得に失敗: 0x{rc:X8}"); return 1; }

            string all = Encoding.Unicode.GetString(buf, 0, size * 2);
            string[] readers = all.Split('\0', StringSplitOptions.RemoveEmptyEntries);
            if (readers.Length == 0)
            {
                Console.WriteLine("PC/SC リーダーが見つかりません。");
                return 0;
            }

            foreach (string reader in readers)
            {
                Console.WriteLine($"リーダー: {reader}");
                rc = SCardConnectW(ctx, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                    out IntPtr card, out IntPtr proto);
                if (rc != 0)
                {
                    Console.WriteLine($"  接続不可 (カード未挿入/非接触で未検出の可能性): 0x{rc:X8}");
                    continue;
                }

                int readerLen = 0, atrLen = 0, state, protocol;
                StringBuilder name = new StringBuilder(256);
                readerLen = name.Capacity;
                byte[] atr = new byte[64];
                atrLen = atr.Length;
                rc = SCardStatusW(card, name, ref readerLen, out state, out protocol, atr, ref atrLen);
                if (rc == 0)
                {
                    // ATRが返れば、カードが挿入されて通電している
                    Console.WriteLine($"  状態: 0x{state:X}  カード検出: {(atrLen > 0 ? "はい" : "いいえ")}");
                    if (atrLen > 0)
                        Console.WriteLine($"  ATR: {BitConverter.ToString(atr, 0, atrLen)}");
                }
                else
                {
                    Console.WriteLine($"  状態取得失敗: 0x{rc:X8}");
                }
                SCardDisconnect(card, 0);
            }
            return 0;
        }
        finally
        {
            SCardReleaseContext(ctx);
        }
    }
}
