using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.NativeGateway.Transport;

/// <summary>Bounded, stateless RFC 2759 authenticator. The caller owns the lease, timeout,
/// fresh challenge, attempt limits, credential lifetime and protected transport.</summary>
public static class MsChapV2
{
    public const int ChallengeSize = 16;
    public const int MaxNameBytes = 256;
    public const int MaxPasswordChars = 256;

    /// <summary>Creates a CHAP Challenge and returns its random value separately for the lease.</summary>
    public static byte[] CreateChallenge(byte identifier, ReadOnlySpan<byte> serverName, out byte[] challenge)
    {
        CheckName(serverName);
        challenge = RandomNumberGenerator.GetBytes(ChallengeSize);
        var packet = new byte[21 + serverName.Length];
        packet[0] = 1; packet[1] = identifier;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[4] = ChallengeSize;
        challenge.CopyTo(packet, 5); serverName.CopyTo(packet.AsSpan(21));
        return packet;
    }

    /// <summary>Checks a complete CHAP Response, including exact identity and identifier.
    /// Success is a complete CHAP Success carrying RFC 2759 S= mutual proof.
    /// Password is caller-owned UTF-16 and is never retained. Empty success means rejection.</summary>
    public static bool TryVerify(ReadOnlySpan<byte> packet, byte identifier, ReadOnlySpan<byte> authenticatorChallenge,
        ReadOnlySpan<byte> expectedIdentity, ReadOnlySpan<char> password, out byte[] success)
    {
        success = [];
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows CNG is required.");
        CheckName(expectedIdentity);
        if (authenticatorChallenge.Length != ChallengeSize || password.Length is < 1 or > MaxPasswordChars)
            throw new ArgumentException("Invalid challenge or credential length.");
        // Fixed value: peer challenge (16), reserved (8), NT response (24), flags (1).
        if (packet.Length < 55 || packet.Length > 54 + MaxNameBytes || packet[0] != 2 || packet[1] != identifier ||
            BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2)) != packet.Length || packet[4] != 49 ||
            !packet.Slice(21, 8).SequenceEqual(new byte[8]) || packet[53] != 0 ||
            !packet[54..].SequenceEqual(expectedIdentity)) return false;

        byte[] passwordBytes = new byte[checked(password.Length * 2)];
        byte[] passwordHash = new byte[16], hashHash = new byte[16], expected = new byte[24];
        try
        {
            // RFC 2759 hashes the little-endian UTF-16 code units, with no terminator.
            for (int i = 0; i < password.Length; i++)
                BinaryPrimitives.WriteUInt16LittleEndian(passwordBytes.AsSpan(i * 2, 2), password[i]);
            Cng.Md4(passwordBytes, passwordHash);
            var user = expectedIdentity;
            int slash = user.LastIndexOf((byte)'\\');
            if (slash >= 0) user = user[(slash + 1)..];
            if (user.IsEmpty) return false;
            Span<byte> challenge = stackalloc byte[8];
            ChallengeHash(packet.Slice(5, 16), authenticatorChallenge, user, challenge);
            ChallengeResponse(challenge, passwordHash, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, packet.Slice(29, 24))) return false;
            Cng.Md4(passwordHash, hashHash);
            byte[] firstInput = new byte[16 + 24 + Magic1.Length];
            byte[] secondInput = new byte[20 + 8 + Magic2.Length];
            Span<byte> first = stackalloc byte[20];
            Span<byte> proof = stackalloc byte[20];
            try
            {
                hashHash.CopyTo(firstInput, 0); expected.CopyTo(firstInput, 16); Magic1.CopyTo(firstInput, 40);
                SHA1.HashData(firstInput, first);
                first.CopyTo(secondInput); challenge.CopyTo(secondInput.AsSpan(20)); Magic2.CopyTo(secondInput, 28);
                SHA1.HashData(secondInput, proof);
                success = new byte[46]; success[0] = 3; success[1] = identifier;
                BinaryPrimitives.WriteUInt16BigEndian(success.AsSpan(2), (ushort)success.Length);
                success[4] = (byte)'S'; success[5] = (byte)'=';
                Encoding.ASCII.GetBytes(Convert.ToHexString(proof), success.AsSpan(6));
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(firstInput); CryptographicOperations.ZeroMemory(secondInput); CryptographicOperations.ZeroMemory(first); CryptographicOperations.ZeroMemory(proof); CryptographicOperations.ZeroMemory(challenge); }
        }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); CryptographicOperations.ZeroMemory(passwordHash); CryptographicOperations.ZeroMemory(hashHash); CryptographicOperations.ZeroMemory(expected); }
    }

    private static readonly byte[] Magic1 = Encoding.ASCII.GetBytes("Magic server to client signing constant");
    private static readonly byte[] Magic2 = Encoding.ASCII.GetBytes("Pad to make it do more than one iteration");

    private static void CheckName(ReadOnlySpan<byte> name)
    {
        if (name.Length is < 1 or > MaxNameBytes) throw new ArgumentException("Name length is out of bounds.");
        foreach (byte b in name) if (b < 0x21 || b > 0x7e) throw new ArgumentException("Name must contain printable ASCII without spaces.");
    }

    private static void ChallengeHash(ReadOnlySpan<byte> peer, ReadOnlySpan<byte> auth, ReadOnlySpan<byte> user, Span<byte> result)
    {
        Span<byte> input = stackalloc byte[32 + MaxNameBytes];
        peer.CopyTo(input); auth.CopyTo(input[16..]); user.CopyTo(input[32..]);
        Span<byte> hash = stackalloc byte[20];
        try { SHA1.HashData(input[..(32 + user.Length)], hash); hash[..8].CopyTo(result); }
        finally { CryptographicOperations.ZeroMemory(input); CryptographicOperations.ZeroMemory(hash); }
    }

    private static void ChallengeResponse(ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> hash, Span<byte> response)
    {
        Span<byte> padded = stackalloc byte[21]; padded.Clear(); hash.CopyTo(padded);
        Span<byte> key = stackalloc byte[8];
        try
        {
            for (int i = 0; i < 3; i++)
            {
                var s = padded.Slice(i * 7, 7);
                key[0] = (byte)(s[0] & 0xfe); key[1] = (byte)((s[0] << 7 | s[1] >> 1) & 0xfe);
                key[2] = (byte)((s[1] << 6 | s[2] >> 2) & 0xfe); key[3] = (byte)((s[2] << 5 | s[3] >> 3) & 0xfe);
                key[4] = (byte)((s[3] << 4 | s[4] >> 4) & 0xfe); key[5] = (byte)((s[4] << 3 | s[5] >> 5) & 0xfe);
                key[6] = (byte)((s[5] << 2 | s[6] >> 6) & 0xfe); key[7] = (byte)((s[6] << 1) & 0xfe);
                for (int j = 0; j < 8; j++) key[j] |= (byte)((System.Numerics.BitOperations.PopCount((uint)key[j]) & 1) ^ 1);
                Cng.Des(key, challenge, response.Slice(i * 8, 8));
            }
        }
        finally { CryptographicOperations.ZeroMemory(padded); CryptographicOperations.ZeroMemory(key); }
    }

    private static class Cng
    {
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] private static extern int BCryptOpenAlgorithmProvider(out IntPtr alg, string id, string? implementation, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptCloseAlgorithmProvider(IntPtr alg, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptCreateHash(IntPtr alg, out IntPtr hash, IntPtr obj, int objLen, IntPtr secret, int secretLen, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptHashData(IntPtr hash, byte[] input, int len, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptFinishHash(IntPtr hash, byte[] output, int len, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptDestroyHash(IntPtr hash);
        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)] private static extern int BCryptSetProperty(IntPtr obj, string property, byte[] input, int len, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptGenerateSymmetricKey(IntPtr alg, out IntPtr key, IntPtr obj, int objLen, byte[] secret, int secretLen, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptEncrypt(IntPtr key, byte[] input, int inputLen, IntPtr padding, IntPtr iv, int ivLen, byte[] output, int outputLen, out int written, int flags);
        [DllImport("bcrypt.dll")] private static extern int BCryptDestroyKey(IntPtr key);
        private static void Ok(int status) { if (status < 0) throw new CryptographicException($"Windows CNG failed: 0x{status:X8}"); }
        internal static void Md4(ReadOnlySpan<byte> input, Span<byte> output)
        {
            IntPtr alg = IntPtr.Zero, hash = IntPtr.Zero; byte[] data = input.ToArray(), result = new byte[16];
            try { Ok(BCryptOpenAlgorithmProvider(out alg, "MD4", null, 0)); Ok(BCryptCreateHash(alg, out hash, IntPtr.Zero, 0, IntPtr.Zero, 0, 0)); Ok(BCryptHashData(hash, data, data.Length, 0)); Ok(BCryptFinishHash(hash, result, result.Length, 0)); result.CopyTo(output); }
            finally { if (hash != IntPtr.Zero) BCryptDestroyHash(hash); if (alg != IntPtr.Zero) BCryptCloseAlgorithmProvider(alg, 0); CryptographicOperations.ZeroMemory(data); CryptographicOperations.ZeroMemory(result); }
        }
        internal static void Des(ReadOnlySpan<byte> keyBytes, ReadOnlySpan<byte> input, Span<byte> output)
        {
            IntPtr alg = IntPtr.Zero, key = IntPtr.Zero; byte[] secret = keyBytes.ToArray(), data = input.ToArray(), result = new byte[8];
            try
            {
                Ok(BCryptOpenAlgorithmProvider(out alg, "DES", null, 0));
                byte[] ecb = Encoding.Unicode.GetBytes("ChainingModeECB\0");
                Ok(BCryptSetProperty(alg, "ChainingMode", ecb, ecb.Length, 0));
                Ok(BCryptGenerateSymmetricKey(alg, out key, IntPtr.Zero, 0, secret, secret.Length, 0));
                Ok(BCryptEncrypt(key, data, data.Length, IntPtr.Zero, IntPtr.Zero, 0, result, result.Length, out int written, 0));
                if (written != 8) throw new CryptographicException("Unexpected DES result length.");
                result.CopyTo(output);
            }
            finally { if (key != IntPtr.Zero) BCryptDestroyKey(key); if (alg != IntPtr.Zero) BCryptCloseAlgorithmProvider(alg, 0); CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(data); CryptographicOperations.ZeroMemory(result); }
        }
    }
}
