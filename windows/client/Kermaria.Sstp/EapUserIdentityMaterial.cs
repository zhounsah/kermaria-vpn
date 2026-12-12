using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.Sstp;

// Parses only a buffer whose complete extent is independently known by its caller.
// This does not call RasGetEapUserIdentity, establish provenance, prove authentication,
// or mint a dial capability. The caller retains responsibility for wiping its source.
internal sealed class EapUserIdentityMaterial : IDisposable
{
    private const int MaxNameChars = 256, MaxPayloadBytes = 65536;
    private static readonly int SizeOffset = (int)Marshal.OffsetOf<RASEAPUSERIDENTITYW>("dwSizeofEapInfo");
    private static readonly int DataOffset = (int)Marshal.OffsetOf<RASEAPUSERIDENTITYW>("pbEapInfo");
    private readonly byte[] data;
    private bool disposed;

    private EapUserIdentityMaterial(byte[] data) => this.data = data;
    internal ReadOnlySpan<byte> Data => !disposed ? data : throw new ObjectDisposedException(nameof(EapUserIdentityMaterial));

    internal static bool TryCopy(ReadOnlySpan<byte> buffer, ReadOnlySpan<char> expectedIdentity, out EapUserIdentityMaterial? material)
    {
        material = null;
        if (expectedIdentity.Length is < 1 or > MaxNameChars || SizeOffset < (MaxNameChars + 1) * sizeof(char) ||
            DataOffset < SizeOffset + sizeof(uint) || buffer.Length < DataOffset) return false;
        for (int i = 0; i < expectedIdentity.Length; i++)
        {
            char c = expectedIdentity[i];
            if (char.IsControl(c) || char.IsSurrogate(c) ||
                BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(i * sizeof(char), sizeof(char))) != c) return false;
        }
        if (BinaryPrimitives.ReadUInt16LittleEndian(buffer.Slice(expectedIdentity.Length * sizeof(char), sizeof(char))) != 0) return false;
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(buffer.Slice(SizeOffset, sizeof(uint)));
        if (length is 0 or > MaxPayloadBytes || length > (uint)(buffer.Length - DataOffset)) return false;
        material = new EapUserIdentityMaterial(buffer.Slice(DataOffset, (int)length).ToArray());
        return true;
    }

    // Must be serialized with readers; this object owns only its copied payload.
    public void Dispose()
    {
        if (disposed) return;
        CryptographicOperations.ZeroMemory(data);
        disposed = true;
    }

    public override string ToString() => "EapUserIdentityMaterial [masquée]";
}
