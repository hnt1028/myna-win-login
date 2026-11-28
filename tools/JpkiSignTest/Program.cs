using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// JPKI 利用者証明用の「PIN照合 → チャレンジに署名 → 証明書の公開鍵で検証」を確認するプログラム。
// 署名は PSO COMPUTE DIGITAL SIGNATURE（00 2A 00 80）、秘密鍵EFは 0x0017、PIN EFは 0x0018、証明書EFは 0x000A。
// PINはユーザーが端末で入力する。PINは画面に表示せず、保存しない。
internal static class Program
{
    private const int SCARD_SCOPE_USER = 0;
    private const int SCARD_SHARE_SHARED = 2;
    private const int SCARD_PROTOCOL_T0 = 1;
    private const int SCARD_PROTOCOL_T1 = 2;

    // SHA-256 の DigestInfo プレフィックス（PKCS#1 v1.5）
    private static readonly byte[] Sha256DigestInfoPrefix =
        { 0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };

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

    // 指定EFの全内容を読む（DERの長さから必要量を判定）
    private static byte[] ReadEf(IntPtr card, int proto, ushort fid)
    {
        var sel = Transmit(card, proto, out _, 0x00, 0xA4, 0x02, 0x0C, 0x02, (byte)(fid >> 8), (byte)(fid & 0xFF));
        if (sel != 0x9000) throw new InvalidOperationException($"EF 0x{fid:X4} SELECT 失敗: SW={sel:X4}");

        var result = new System.Collections.Generic.List<byte>();
        int offset = 0, needed = -1;
        while (true)
        {
            var sw = Transmit(card, proto, out var chunk, 0x00, 0xB0, (byte)(offset >> 8), (byte)(offset & 0xFF), 0xE0);
            if (sw == 0x6282 || sw == 0x6B00 || chunk.Length == 0) break;
            if (sw != 0x9000) throw new InvalidOperationException($"READ BINARY 失敗: SW={sw:X4}");
            result.AddRange(chunk);
            offset += chunk.Length;
            if (needed < 0 && result.Count >= 2 && result[0] == 0x30)
            {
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
        Console.Write("利用者証明用PIN（4桁・半角）を入力してEnter: ");
        var pin = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (pin.Length > 0) pin.Length--; continue; }
            if (key.KeyChar >= '0' && key.KeyChar <= '9' && pin.Length < 4) pin.Append(key.KeyChar);
        }
        Console.WriteLine();
        if (pin.Length != 4) { Console.WriteLine("4桁ではないため、何も送らずに終了します。"); return 1; }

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

                // 1) JPKI AP選択
                ushort sw = Transmit(card, proto, out _, 0x00, 0xA4, 0x04, 0x0C, 0x0A,
                    0xD3, 0x92, 0xF0, 0x00, 0x26, 0x01, 0x00, 0x00, 0x00, 0x01);
                if (sw != 0x9000) { Console.WriteLine($"AP SELECT 失敗: SW={sw:X4}"); return 1; }

                // 2) 利用者証明用PIN（EF 0x0018）を選択して VERIFY を1回だけ送る（ASCII 4バイト、パディングなし）
                sw = Transmit(card, proto, out _, 0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x18);
                if (sw != 0x9000) { Console.WriteLine($"PIN EF SELECT 失敗: SW={sw:X4}"); return 1; }
                var pinBytes = pin.ToString().Select(c => (byte)c).ToArray();
                sw = Transmit(card, proto, out _, new byte[] { 0x00, 0x20, 0x00, 0x80, 0x04 }.Concat(pinBytes).ToArray());
                if (sw != 0x9000)
                {
                    if ((sw & 0xFFF0) == 0x63C0) Console.WriteLine($"照合失敗。残り試行回数: {sw & 0x0F}");
                    else if (sw == 0x6983) Console.WriteLine("PINがロックされています。");
                    else Console.WriteLine($"照合失敗: SW={sw:X4}");
                    return 1;
                }
                Console.WriteLine("PIN照合: 成功");

                // 3) ランダムなチャレンジのハッシュ（SHA-256）を DigestInfo にして署名（PIN照合の直後に行う）
                byte[] challenge = RandomNumberGenerator.GetBytes(32);
                byte[] hash = SHA256.HashData(challenge);
                byte[] digestInfo = Sha256DigestInfoPrefix.Concat(hash).ToArray();

                // 秘密鍵EF 0x0017 を選択してから PSO COMPUTE DIGITAL SIGNATURE（00 2A 00 80）
                sw = Transmit(card, proto, out _, 0x00, 0xA4, 0x02, 0x0C, 0x02, 0x00, 0x17);
                if (sw != 0x9000) { Console.WriteLine($"秘密鍵EF SELECT 失敗: SW={sw:X4}"); return 1; }

                // 公的個人認証の署名: CLA=80, INS=2A, P1P2=00 80（解説の例に従う）。MSE SETは不要。Le=00 で256バイトの署名を受け取る
                var signApdu = new byte[] { 0x80, 0x2A, 0x00, 0x80, (byte)digestInfo.Length }.Concat(digestInfo).Concat(new byte[] { 0x00 }).ToArray();
                sw = Transmit(card, proto, out byte[] signature, signApdu);
                if (sw != 0x9000) { Console.WriteLine($"署名失敗: SW={sw:X4}"); return 1; }
                Console.WriteLine($"署名取得: {signature.Length} bytes");

                // 5) 証明書（EF 0x000A）を読み、公開鍵で検証（PKCS#1 v1.5, SHA-256）
                byte[] der = ReadEf(card, proto, 0x000A);
                var cert = new X509Certificate2(der);
                using var rsa = cert.GetRSAPublicKey();
                bool ok = rsa != null && rsa.VerifyHash(hash, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Console.WriteLine(ok ? "署名検証: 成功（カードは秘密鍵を持ち、PINで認証された）" : "署名検証: 失敗");
                return ok ? 0 : 1;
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
