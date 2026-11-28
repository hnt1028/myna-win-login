using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// 公的個人認証（JPKI）の利用者証明用電子証明書を読み出す確認プログラム。
// 読み出しのみ（PIN照合・署名は行わない）。証明書の内容は保存せず、有効期限などの最小限の情報だけを表示する。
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

    private static (ushort sw, byte[] data) Transmit(IntPtr card, int protocol, params byte[] apdu)
    {
        var pci = new SCARD_IO_REQUEST { dwProtocol = protocol, cbPciLength = Marshal.SizeOf<SCARD_IO_REQUEST>() };
        byte[] recv = new byte[512];
        int recvLen = recv.Length;
        int rc = SCardTransmit(card, ref pci, apdu, apdu.Length, IntPtr.Zero, recv, ref recvLen);
        if (rc != 0) throw new InvalidOperationException($"SCardTransmit 失敗: 0x{rc:X8}");
        if (recvLen < 2) throw new InvalidOperationException("応答が短すぎます");
        ushort sw = (ushort)((recv[recvLen - 2] << 8) | recv[recvLen - 1]);
        return (sw, recv.Take(recvLen - 2).ToArray());
    }

    // 指定EFを選択し、DER形式の証明書を読み出す
    private static byte[] ReadEf(IntPtr card, int proto, ushort fid)
    {
        var sel = Transmit(card, proto, 0x00, 0xA4, 0x02, 0x0C, 0x02, (byte)(fid >> 8), (byte)(fid & 0xFF));
        Console.WriteLine($"  EF 0x{fid:X4} SELECT: SW={sel.sw:X4}");
        if (sel.sw != 0x9000) return null;

        var result = new System.Collections.Generic.List<byte>();
        int offset = 0;
        int needed = -1;
        while (true)
        {
            var rd = Transmit(card, proto, 0x00, 0xB0, (byte)(offset >> 8), (byte)(offset & 0xFF), 0xE0);
            if (rd.sw == 0x6282 || rd.sw == 0x6B00) break; // EOFまたは範囲外
            if (rd.sw != 0x9000) { Console.WriteLine($"  READ BINARY 失敗: SW={rd.sw:X4}"); return null; }
            if (rd.data.Length == 0) break;
            result.AddRange(rd.data);
            offset += rd.data.Length;

            if (needed < 0 && result.Count >= 4 && result[0] == 0x30)
            {
                // DERの長さから必要なバイト数を求める
                int lenByte = result[1];
                if ((lenByte & 0x80) == 0) needed = 2 + lenByte;
                else
                {
                    int n = lenByte & 0x7F;
                    if (result.Count < 2 + n) continue;
                    int len = 0;
                    for (int i = 0; i < n; i++) len = (len << 8) | result[2 + i];
                    needed = 2 + n + len;
                }
            }
            if (needed >= 0 && result.Count >= needed) break;
            if (result.Count > 8192) break;
        }
        return result.ToArray();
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
                // JPKI アプリケーションを選択（PINは使わない）
                var ap = Transmit(card, proto, 0x00, 0xA4, 0x04, 0x0C, 0x0A,
                    0xD3, 0x92, 0xF0, 0x00, 0x26, 0x01, 0x00, 0x00, 0x00, 0x01);
                Console.WriteLine($"JPKI AP SELECT: SW={ap.sw:X4}");
                if (ap.sw != 0x9000) return 1;

                // 利用者証明用電子証明書の候補EFを順に試す
                foreach (ushort fid in new ushort[] { 0x0001, 0x000A })
                {
                    byte[] der = ReadEf(card, proto, fid);
                    if (der == null || der.Length == 0) continue;
                    try
                    {
                        var cert = new X509Certificate2(der);
                        Console.WriteLine($"  証明書として解析成功 (EF 0x{fid:X4})");
                        Console.WriteLine($"  発行者: {cert.Issuer}");
                        Console.WriteLine($"  有効期間: {cert.NotBefore:yyyy-MM-dd} ～ {cert.NotAfter:yyyy-MM-dd}");
                        Console.WriteLine($"  鍵アルゴリズム: {cert.PublicKey.Oid.FriendlyName}  鍵長: {cert.PublicKey.EncodedKeyValue.RawData.Length} bytes");
                        Console.WriteLine($"  Key Usage/EKU: {string.Join(", ", System.Linq.Enumerable.Select(cert.Extensions, e => e.Oid?.FriendlyName))}");
                        return 0;
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"  DERとして解析できず: {ex.GetType().Name}");
                    }
                }
                Console.WriteLine("証明書を取得できませんでした。候補EFの見直しが必要です。");
                return 1;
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
