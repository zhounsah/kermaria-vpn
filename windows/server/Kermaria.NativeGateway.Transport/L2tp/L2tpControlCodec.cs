using System.Buffers.Binary;

namespace Kermaria.NativeGateway.Transport.L2tp;

public sealed record L2tpAvp(bool Mandatory, bool Hidden, ushort Vendor, ushort Type, byte[] Value);
public sealed record L2tpControlPacket(ushort TunnelId, ushort SessionId, ushort Ns, ushort Nr, IReadOnlyList<L2tpAvp> Avps);

/// <summary>Bounded RFC 2661 control-message codec. Data packets are outside this codec.</summary>
public static class L2tpControlCodec
{
    public const int MaxPacket = 4096, MaxAvps = 64;
    private const ushort ControlMask = 0xCB0F, ControlFlags = 0xC802;
    private static ushort U16(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt16BigEndian(b);
    private static void Put(Span<byte> b, ushort v) => BinaryPrimitives.WriteUInt16BigEndian(b, v);

    public static L2tpControlPacket Parse(ReadOnlySpan<byte> data)
    {
        // Reserved header bits are ignored on receipt as required by RFC 2661 section 3.1.
        if (data.Length is < 12 or > MaxPacket || (U16(data) & ControlMask) != ControlFlags || U16(data[2..]) != data.Length)
            throw new FormatException("Invalid L2TP control header or length.");
        var avps = new List<L2tpAvp>();
        int pos = 12, count = 0;
        while (pos < data.Length)
        {
            if (data.Length - pos < 6 || ++count > MaxAvps) throw new FormatException("Invalid AVP header or count.");
            ushort flags = U16(data[pos..]); int length = flags & 0x03ff;
            if (length < 6 || length > data.Length - pos) throw new FormatException("Invalid AVP length.");
            if (pos == 12 && (flags != 0x8008 || U16(data[(pos + 2)..]) != 0 || U16(data[(pos + 4)..]) != 0))
                throw new FormatException("Message Type must be the first AVP.");
            // Never establish a call that asks for data sequencing, even if its M or reserved bits are malformed.
            if (U16(data[(pos + 2)..]) == 0 && U16(data[(pos + 4)..]) == 39)
                throw new NotSupportedException("Data sequencing is not supported.");
            bool mandatory = (flags & 0x8000) != 0;
            // Reserved AVP bits make the attribute unrecognized, not malformed.
            if ((flags & 0x3c00) != 0)
            {
                if (pos == 12) throw new FormatException("First AVP is unrecognized.");
                if (mandatory) throw new NotSupportedException("Unrecognized mandatory AVP flags.");
            }
            else avps.Add(new(mandatory, (flags & 0x4000) != 0, U16(data[(pos + 2)..]), U16(data[(pos + 4)..]), data.Slice(pos + 6, length - 6).ToArray()));
            pos += length;
        }
        return new(U16(data[4..]), U16(data[6..]), U16(data[8..]), U16(data[10..]), avps);
    }

    public static byte[] Encode(L2tpControlPacket packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        ArgumentNullException.ThrowIfNull(packet.Avps);
        if (packet.Avps.Count > MaxAvps) throw new ArgumentException("Too many AVPs.");
        int length = 12;
        foreach (var a in packet.Avps)
        {
            if (a is null || a.Value is null || a.Value.Length > 1017) throw new ArgumentException("Invalid AVP.");
            length = checked(length + 6 + a.Value.Length);
            if (length > MaxPacket) throw new ArgumentException("Packet exceeds bound.");
        }
        var result = new byte[length];
        Put(result, ControlFlags); Put(result.AsSpan(2), (ushort)length); Put(result.AsSpan(4), packet.TunnelId);
        Put(result.AsSpan(6), packet.SessionId); Put(result.AsSpan(8), packet.Ns); Put(result.AsSpan(10), packet.Nr);
        int pos = 12;
        foreach (var a in packet.Avps)
        {
            Put(result.AsSpan(pos), (ushort)((a.Mandatory ? 0x8000 : 0) | (a.Hidden ? 0x4000 : 0) | (a.Value.Length + 6)));
            Put(result.AsSpan(pos + 2), a.Vendor); Put(result.AsSpan(pos + 4), a.Type);
            a.Value.CopyTo(result, pos + 6); pos += 6 + a.Value.Length;
        }
        return result;
    }
}
