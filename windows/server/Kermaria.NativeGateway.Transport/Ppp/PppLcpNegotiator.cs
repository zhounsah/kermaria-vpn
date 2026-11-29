using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Kermaria.NativeGateway.Transport.Ppp;

/// <summary>Bounded LCP configuration for an LNS requiring MS-CHAPv2.</summary>
public sealed class PppLcpNegotiator
{
    private const int MaxPacket = 512, MaxRequests = 10;
    private readonly byte[] request;
    private readonly uint magic;
    private int peerRequests;
    private bool localAck, peerAck, closed;
    public bool IsOpen => !closed && localAck && peerAck;
    public bool IsClosed => closed;

    public PppLcpNegotiator(byte identifier)
    {
        Span<byte> random = stackalloc byte[4];
        do { RandomNumberGenerator.Fill(random); magic = BinaryPrimitives.ReadUInt32BigEndian(random); } while (magic == 0);
        request = [1, identifier, 0, 19, 1, 4, 0x05, 0xdc, 3, 5, 0xc2, 0x23, 0x81, 5, 6, 0, 0, 0, 0];
        BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(15), magic);
    }

    public byte[] LocalRequest() => request.ToArray();

    /// <summary>Processes one complete LCP packet. Unsupported options are rejected, not negotiated.</summary>
    public bool TryProcess(ReadOnlySpan<byte> packet, out byte[]? reply)
    {
        reply = null;
        if (closed || packet.Length is < 4 or > MaxPacket || BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length) return false;
        if (packet[0] == 2)
        {
            if (packet.Length != request.Length || packet[1] != request[1] || !packet[2..].SequenceEqual(request.AsSpan(2))) return false;
            localAck = true; return true;
        }
        if (packet[0] is 3 or 4)
        {
            if (packet[1] != request[1]) return false;
            closed = true; localAck = peerAck = false; return true; // Never remove the required authentication option.
        }
        if (packet[0] != 1 || IsOpen || peerRequests >= MaxRequests) return false;
        Span<byte> reject = stackalloc byte[MaxPacket - 4];
        Span<byte> nak = stackalloc byte[10];
        Span<bool> seen = stackalloc bool[256];
        seen.Clear();
        Span<byte> randomMagic = stackalloc byte[4];
        int rejectSize = 0, nakSize = 0;
        for (int pos = 4; pos < packet.Length;)
        {
            if (packet.Length - pos < 2) return false;
            byte type = packet[pos]; int length = packet[pos + 1];
            if (length < 2 || length > packet.Length - pos || seen[type]) return false;
            seen[type] = true;
            var option = packet.Slice(pos, length); pos += length;
            if (type == 1)
            {
                if (length != 4) return false;
                if (BinaryPrimitives.ReadUInt16BigEndian(option[2..]) < 1500)
                { nak[nakSize++] = 1; nak[nakSize++] = 4; nak[nakSize++] = 0x05; nak[nakSize++] = 0xdc; }
            }
            else if (type == 2) { if (length != 6) return false; } // ACCM is harmless for encapsulated PPP.
            else if (type == 5)
            {
                if (length != 6) return false;
                uint peerMagic = BinaryPrimitives.ReadUInt32BigEndian(option[2..]);
                if (peerMagic == 0 || peerMagic == magic)
                {
                    uint replacement;
                    do { RandomNumberGenerator.Fill(randomMagic); replacement = BinaryPrimitives.ReadUInt32BigEndian(randomMagic); } while (replacement == 0 || replacement == magic);
                    nak[nakSize++] = 5; nak[nakSize++] = 6; BinaryPrimitives.WriteUInt32BigEndian(nak[nakSize..], replacement); nakSize += 4;
                }
            }
            else { option.CopyTo(reject[rejectSize..]); rejectSize += length; }
        }
        peerRequests++;
        byte code = rejectSize > 0 ? (byte)4 : nakSize > 0 ? (byte)3 : (byte)2;
        ReadOnlySpan<byte> body = code == 4 ? reject[..rejectSize] : code == 3 ? nak[..nakSize] : packet[4..];
        reply = new byte[4 + body.Length]; reply[0] = code; reply[1] = packet[1];
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2), (ushort)reply.Length); body.CopyTo(reply.AsSpan(4));
        peerAck = code == 2;
        return true;
    }
}
