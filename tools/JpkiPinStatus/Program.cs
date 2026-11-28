using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

// JPKI 利用者証明用PINの残り試行回数を確認する。PINは送らない（VERIFYをデータなしで実行し、試行回数は消費しない）。
internal static class Program
{
    private const int SCARD_SCOPE_USER = 0;
    private const int SCARD_SHARE_SHARED = 2;
    private const int SCARD_PROTOCOL_T0 = 1;
    private const int SCARD_PROTOCOL_T1 = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct SCARD_IO_REQUEST
    {
        public int dwProtocol;
        public int cbPciLength;
    }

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

    [DllImport("winscard.dll")]
    private static extern int SCardTransmit(IntPtr card, ref SCARD_IO_REQUEST sendPci, byte[] send, int sendLen,
        IntPtr recvPci, byte[] recv, ref int recvLen);

    private static ushort Transmit(IntPtr card, int protocol, out byte[] data, params byte[] apdu)
    {
        var pci = new SCARD_IO_REQUEST { dwProtocol = protocol, cbPciLength = Marshal.SizeOf<SCARD_IO_REQUEST>() };
        byte[] recv = new byte[512];
        int recvLen = recv.Length;
        int rc = SCardTransmit(card, ref pci, apdu, apdu.Length, IntPtr.Zero, recv, ref recvLen);
        if (rc != 0) throw new InvalidOperationException($"SCardTransmit 失敗: 0x{rc:X8}");
        data = recv.Take(recvLen - 2).ToArray();
        return (ushort)((recv[recvLen - 2] << 8) | recv[recvLen - 1]);
    }

    private static int Main()
    {
        int rc = SCardEstablishContext(SCARD_SCOPE_USER, IntPtr.Zero, IntPtr.Zero, out IntPtr ctx);
        if (rc != 0) { Console.WriteLine($"SCardEstablishContext 失敗: 0x{rc:X8}"); return 1; }
        try
        {
            int size = 0;
            SCardListReadersW(ctx, null, null, ref size);
            byte[] buf = new byte[size * 2];
            rc = SCardListReadersW(ctx, null, buf, ref size);
            if (rc != 0) { Console.WriteLine($"リーダー取得失敗: 0x{rc:X8}"); return 1; }
            string reader = Encoding.Unicode.GetString(buf, 0, size * 2)
                .Split('\0', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (reader == null) { Console.WriteLine("リーダーがありません。"); return 1; }

            rc = SCardConnectW(ctx, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                out IntPtr card, out IntPtr activeProto);
            if (rc != 0) { Console.WriteLine($"カード接続失敗: 0x{rc:X8}"); return 1; }
            try
            {
                int proto = activeProto.ToInt32();
                byte[] d;
                ushort sw = Transmit(card, proto, out d, 0x00, 0xA4, 0x04, 0x0C, 0x0A,
                    0xD3, 0x92, 0xF0, 0x00, 0x26, 0x01, 0x00, 0x00, 0x00, 0x01);
                Console.WriteLine($"JPKI AP SELECT: SW={sw:X4}");
                if (sw != 0x9000) return 1;

                // 利用者証明用PINのEF（0x0018）を選択
                sw = Transmit(card, proto, out d, 0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x18);
                Console.WriteLine($"PIN EF 0x0018 SELECT: SW={sw:X4}");
                if (sw != 0x9000) return 1;

                // データなしのVERIFY: 試行回数を消費せず残り回数だけ返る
                sw = Transmit(card, proto, out d, 0x00, 0x20, 0x00, 0x80);
                if ((sw & 0xFFF0) == 0x63C0)
                    Console.WriteLine($"残り試行回数: {sw & 0x0F}");
                else if (sw == 0x9000)
                    Console.WriteLine("PINは既に照合済み、または要求されていません。");
                else if (sw == 0x6983)
                    Console.WriteLine("PINがロックされています（残り試行回数0）。市区町村窓口での再設定が必要です。");
                else
                    Console.WriteLine($"想定外の応答: SW={sw:X4}");
                return 0;
            }
            finally
            {
                SCardDisconnect(card, 0);
            }
        }
        finally
        {
            SCardReleaseContext(ctx);
        }
    }
}
