using System.Buffers.Binary;

namespace Kermaria.Agent;

// LAB_ONLY codec only; this class never opens a device or claims authorization.
public static class DriverProtocolLab
{
    public const int HeaderSize = 56;
    public const int MinimumFrame = 60;
    public const int MaximumFrame = 1518;

    public static byte[] TxPull(ReadOnlySpan<byte> instance, ReadOnlySpan<byte> organization, ulong generation) =>
        Encode(1, instance, organization, generation, ReadOnlySpan<byte>.Empty);

    public static byte[] RxPush(ReadOnlySpan<byte> instance, ReadOnlySpan<byte> organization, ulong generation, ReadOnlySpan<byte> frame)
    {
        if (frame.Length is < MinimumFrame or > MaximumFrame) throw new ArgumentOutOfRangeException(nameof(frame));
        return Encode(2, instance, organization, generation, frame);
    }

    private static byte[] Encode(byte operation, ReadOnlySpan<byte> instance, ReadOnlySpan<byte> organization, ulong generation, ReadOnlySpan<byte> payload)
    {
        if (instance.Length != 16 || !HasNonzero(instance)) throw new ArgumentException("Invalid instance identity", nameof(instance));
        if (organization.Length != 16 || !HasNonzero(organization)) throw new ArgumentException("Invalid organization identity", nameof(organization));
        if (generation == 0) throw new ArgumentOutOfRangeException(nameof(generation));
        var result = new byte[HeaderSize + payload.Length];
        "KVK1"u8.CopyTo(result);
        result[4] = 1; result[5] = operation;
        instance.CopyTo(result.AsSpan(8)); organization.CopyTo(result.AsSpan(24));
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(40), generation);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(48), (uint)payload.Length);
        payload.CopyTo(result.AsSpan(HeaderSize));
        return result;
    }

    private static bool HasNonzero(ReadOnlySpan<byte> value)
    {
        foreach (var item in value) if (item != 0) return true;
        return false;
    }
}
