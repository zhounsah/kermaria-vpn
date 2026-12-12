using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Kermaria.Sstp;
using Windows.Win32.NetworkManagement.Rras;

internal static partial class Program
{
    private static void EapIdentityFixtures()
    {
        int sizeOffset = (int)Marshal.OffsetOf<RASEAPUSERIDENTITYW>("dwSizeofEapInfo");
        int dataOffset = (int)Marshal.OffsetOf<RASEAPUSERIDENTITYW>("pbEapInfo");
        Check(sizeOffset == 516 && dataOffset == 520);
        byte[] buffer = new byte[dataOffset + 4];
        Encoding.Unicode.GetBytes("fixture-user\0").CopyTo(buffer, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(sizeOffset), 4);
        new byte[] { 1, 2, 3, 4 }.CopyTo(buffer, dataOffset);
        Check(EapUserIdentityMaterial.TryCopy(buffer, "fixture-user", out var material));
        Check(material is not null && material.Data.SequenceEqual(new byte[] { 1, 2, 3, 4 }));
        Check(material!.ToString() == "EapUserIdentityMaterial [masquée]");
        var view = material.Data;
        material.Dispose(); material.Dispose();
        Check(view.SequenceEqual(new byte[4]));
        Check(buffer.AsSpan(dataOffset, 4).SequenceEqual(new byte[] { 1, 2, 3, 4 })); // source belongs to caller
        try { _ = material.Data.Length; throw new InvalidOperationException(); }
        catch (ObjectDisposedException) { }
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "other-user", out _));
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "fixture-user\0", out _));
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "fixture-user\ud800", out _));
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "", out _));
        Check(!EapUserIdentityMaterial.TryCopy(buffer.AsSpan(0, dataOffset - 1), "fixture-user", out _));
        Check(!EapUserIdentityMaterial.TryCopy(buffer.AsSpan(0, buffer.Length - 1), "fixture-user", out _));
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(sizeOffset), 0);
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "fixture-user", out _));
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(sizeOffset), uint.MaxValue);
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "fixture-user", out _));
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(sizeOffset), 4);
        buffer["fixture-user".Length * 2] = 65; // missing terminator at the expected identity boundary
        Check(!EapUserIdentityMaterial.TryCopy(buffer, "fixture-user", out _));
        string maximumName = new('a', 256);
        byte[] maximum = new byte[dataOffset + 65536];
        Encoding.Unicode.GetBytes(maximumName).CopyTo(maximum, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(maximum.AsSpan(sizeOffset), 65536);
        maximum[^1] = 1;
        Check(EapUserIdentityMaterial.TryCopy(maximum, maximumName, out var maxMaterial));
        Check(maxMaterial is not null && maxMaterial.Data.Length == 65536 && maxMaterial.Data[^1] == 1);
        maxMaterial!.Dispose();
        BinaryPrimitives.WriteUInt32LittleEndian(maximum.AsSpan(sizeOffset), 65537);
        Check(!EapUserIdentityMaterial.TryCopy(maximum, maximumName, out _));
        Check(!EapUserIdentityMaterial.TryCopy(maximum, maximumName + "a", out _));
    }
}
