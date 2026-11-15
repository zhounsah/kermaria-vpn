using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;

namespace Kermaria.Agent;

internal interface IDriverDataV2IoLab : IDriverControlIoLab { }

internal sealed record DriverDataV2Options(bool Enabled, int BatchFrames, Func<EventWaitHandle>? EventFactory = null, bool StatsSupported = false)
{
    internal static DriverDataV2Options Negotiate(IDriverControlIoLab io)
    {
        var mode = (Environment.GetEnvironmentVariable("KVPN_L2_DATAPATH") ?? "auto").ToLowerInvariant();
        if (mode is not ("legacy" or "events" or "batch" or "auto")) throw new ArgumentException("Mode de données invalide");
        var text = Environment.GetEnvironmentVariable("KVPN_L2_BATCH_FRAMES");
        var frames = text is null ? 32 : int.TryParse(text, out var n) && n is 16 or 32 or 64 ? n : throw new ArgumentException("Taille de lot invalide");
        if (io is not IDriverDataV2IoLab) return new(false, frames);
        var output = new byte[32];
        uint features;
        try { features = DriverDataV2Lab.ParseCaps(output, io.Call(DriverDataV2Lab.CapsCode, DriverDataV2Lab.CapsRequest(), output)); }
        catch (IOException e) when (e.InnerException is Win32Exception w && w.NativeErrorCode is 1 or 50)
        {
            if (mode is "events" or "batch") throw new NotSupportedException("Capacités de données v2 indisponibles", e);
            return new(false, frames);
        }
        var dataSupported = (features & DriverDataV2Lab.DataFeatures) == DriverDataV2Lab.DataFeatures;
        if (!dataSupported && mode is "events" or "batch") throw new NotSupportedException("Capacités événementielles et batch indisponibles");
        return new(mode != "legacy" && dataSupported, mode == "events" ? 1 : frames, StatsSupported: (features & DriverDataV2Lab.StatsFeature) != 0);
    }
}

internal static class DriverDataV2Lab
{
    internal const uint CapsCode = (0x22u << 16) | (1u << 14) | (0x80Fu << 2);
    internal const uint TxCode = (0x22u << 16) | (1u << 14) | (0x810u << 2);
    internal const uint RxCode = (0x22u << 16) | (2u << 14) | (0x811u << 2);
    internal const uint NotifyCode = (0x22u << 16) | (2u << 14) | (0x812u << 2);
    internal const uint StatsCode = (0x22u << 16) | (1u << 14) | (0x813u << 2);
    // windows/driver/kvp_data_v2_lab.h: fixed wire limits and independent feature bits.
    internal const uint DataFeatures = 1u | 2u | 4u, StatsFeature = 8u;
    internal const uint KnownFeatures = DataFeatures | StatsFeature;
    internal const int MaxFrames = 64, MaxFrame = 1514, MaxReply = 16 + MaxFrames * (4 + MaxFrame);
    // ndis_queue_lab.h has a configurable positive ULONG capacity, independent
    // of the 64-frame batch limit. ndis_queue_lab.c indexes with head+count+i;
    // cap at half ULONG_MAX so that sum cannot wrap before the modulo. This
    // field is informational: it must never size an agent buffer/allocation.
    internal const uint MaxQueueFrames = uint.MaxValue / 2;
    internal static byte[] CapsRequest() => [.. "KDC2"u8, 2, 0, 8, 0];
    internal static uint ParseCaps(byte[] b, uint length)
    {
        if (length != 32 || b.Length < 32 || !b.AsSpan(0, 8).SequenceEqual("KDC2\u0002\0\u0020\0"u8) ||
            (U32(b, 8) & ~KnownFeatures) != 0 || U32(b, 12) != MaxFrames || U32(b, 16) != MaxFrame || U32(b, 20) != MaxReply ||
            U32(b, 24) is 0 or > MaxQueueFrames || U32(b, 28) != 0)
            throw new InvalidDataException("Capacités de données v2 invalides");
        return U32(b, 8);
    }
    internal static byte[] Request(ushort op, byte[] instance, byte[] org, ulong generation, uint count = 0, ulong handle = 0, IReadOnlyList<ReadOnlyMemory<byte>>? frames = null)
    {
        var b = new byte[RequestLength(op, instance, org, generation, count, handle, frames)];
        EncodeRequest(b, op, instance, org, generation, count, handle, frames);
        return b;
    }
    internal static int RequestLength(ushort op, byte[] instance, byte[] org, ulong generation, uint count = 0, ulong handle = 0, IReadOnlyList<ReadOnlyMemory<byte>>? frames = null)
    {
        if (instance.Length != 16 || org.Length != 16 || generation == 0 || op is < 1 or > 4 || (op != 3 && handle != 0)) throw new ArgumentException("Liaison v2 invalide");
        int body = 0;
        if (op == 2)
        {
            if (frames is null || frames.Count is < 1 or > MaxFrames || count != frames.Count) throw new ArgumentException("Lot RX invalide");
            foreach (var frame in frames) { if (!DriverProtocolLab.IsUntaggedAccessFrame(frame.Span)) throw new InvalidDataException("Trame RX access invalide"); body = checked(body + 4 + frame.Length); }
        }
        else if (frames is not null || (op == 1 ? count is < 1 or > MaxFrames : count != 0)) throw new ArgumentException("Requête v2 invalide");
        return checked(64 + body);
    }
    internal static int EncodeRequest(Span<byte> destination, ushort op, byte[] instance, byte[] org, ulong generation, uint count = 0, ulong handle = 0, IReadOnlyList<ReadOnlyMemory<byte>>? frames = null)
    {
        int length = RequestLength(op, instance, org, generation, count, handle, frames);
        if (destination.Length < length) throw new ArgumentException("Buffer de requête v2 trop court", nameof(destination));
        var b = destination[..length];
        "KVD2"u8.CopyTo(b); W16(b, 4, 2); W16(b, 6, op);
        instance.AsSpan().CopyTo(b[8..]); org.AsSpan().CopyTo(b[24..]); BinaryPrimitives.WriteUInt64LittleEndian(b[40..], generation);
        W32(b, 48, count); W32(b, 52, (uint)(length - 64)); BinaryPrimitives.WriteUInt64LittleEndian(b[56..], handle);
        var pos = 64; if (frames is not null) foreach (var f in frames) { W32(b, pos, (uint)f.Length); pos += 4; f.Span.CopyTo(b[pos..]); pos += f.Length; }
        return length;
    }
    internal static ReadOnlyMemory<byte>[] ParseReply(byte[] b, uint length, ushort op, int limit)
    {
        if (length < 16 || length > b.Length || !b.AsSpan(0, 4).SequenceEqual("KVR2"u8) || U16(b, 4) != 2 || U16(b, 6) != op) throw new InvalidDataException("Réponse v2 invalide");
        var count = U32(b, 8); var body = U32(b, 12);
        if (count > limit || count > MaxFrames || body != length - 16) throw new InvalidDataException("Limites de réponse v2 invalides");
        if (op == 2) { if (count != limit || body != 0) throw new InvalidDataException("Acquittement RX invalide"); return []; }
        var result = new ReadOnlyMemory<byte>[count]; int pos = 16;
        for (int i = 0; i < result.Length; i++)
        {
            if (pos > length - 4) throw new InvalidDataException("Trame TX tronquée");
            var size = U32(b, pos); pos += 4;
            if (size > MaxFrame || size > length - pos || !DriverProtocolLab.IsUntaggedAccessFrame(b.AsSpan(pos, (int)size))) throw new InvalidDataException("Trame TX access invalide");
            result[i] = b.AsMemory(pos, (int)size); pos += (int)size;
        }
        if (pos != length) throw new InvalidDataException("Octets TX supplémentaires");
        return result;
    }
    internal static ulong[] ParseStats(byte[] b, uint length, ulong generation)
    {
        if (length != 272 || b.Length < 272 || !b.AsSpan(0, 4).SequenceEqual("KVS2"u8) || U16(b, 4) != 2 || U16(b, 6) != 272 || BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(8)) != generation || generation == 0) throw new InvalidDataException("Statistiques v2 invalides");
        var counters = new ulong[32]; for (int i = 0; i < counters.Length; i++) counters[i] = BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(16 + i * 8)); return counters;
    }
    private static ushort U16(byte[] b, int p) => BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(p));
    private static uint U32(byte[] b, int p) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(p));
    private static void W16(Span<byte> b, int p, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(b[p..], v);
    private static void W32(Span<byte> b, int p, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b[p..], v);
}
