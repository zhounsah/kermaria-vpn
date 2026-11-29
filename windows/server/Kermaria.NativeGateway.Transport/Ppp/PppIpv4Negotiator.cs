using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Kermaria.NativeGateway.Transport.Ppp;

public sealed record PppIpcpReply(byte[] Packet, bool PeerAddressConfirmed);

/// <summary>IPCP for an already authenticated peer with one assigned IPv4 address.</summary>
/// <remarks>This codec neither authenticates the peer nor grants access to its data path.</remarks>
public sealed class PppIpv4Negotiator
{
    private const int HeaderLength = 4;
    private const int MaximumPacketLength = 512;
    private const byte ConfigureRequest = 1, ConfigureAck = 2, ConfigureNak = 3, ConfigureReject = 4;
    private const byte IpAddress = 3, PrimaryDns = 129, SecondaryDns = 131;

    private readonly byte[] localAddress;
    private readonly byte[] peerAddress;
    private readonly byte[]? primaryDns;
    private readonly byte[]? secondaryDns;

    public PppIpv4Negotiator(IPAddress localAddress, IPAddress peerAddress,
        IPAddress? primaryDns = null, IPAddress? secondaryDns = null)
    {
        this.localAddress = ReadUsableIpv4(localAddress, nameof(localAddress));
        this.peerAddress = ReadUsableIpv4(peerAddress, nameof(peerAddress));
        if (this.localAddress.AsSpan().SequenceEqual(this.peerAddress))
            throw new ArgumentException("The two PPP endpoints require distinct addresses.", nameof(peerAddress));
        this.primaryDns = primaryDns is null ? null : ReadUsableIpv4(primaryDns, nameof(primaryDns));
        this.secondaryDns = secondaryDns is null ? null : ReadUsableIpv4(secondaryDns, nameof(secondaryDns));
    }

    public byte[] RequestLocalAddress(byte identifier)
    {
        var result = Packet(ConfigureRequest, identifier, 6);
        WriteAddress(result.AsSpan(HeaderLength), IpAddress, localAddress);
        return result;
    }

    public bool AcknowledgesLocalAddress(ReadOnlySpan<byte> packet, byte identifier)
    {
        if (!TryBody(packet, ConfigureAck, out var body) || packet[1] != identifier || body.Length != 6)
            return false;
        return body[0] == IpAddress && body[1] == 6 && body[2..].SequenceEqual(localAddress);
    }

    public PppIpcpReply? RespondToPeer(ReadOnlySpan<byte> packet)
    {
        if (!TryBody(packet, ConfigureRequest, out var body)) return null;
        Span<byte> reject = stackalloc byte[MaximumPacketLength - HeaderLength];
        Span<byte> nak = stackalloc byte[18]; // Address and at most two DNS addresses.
        int rejectLength = 0, nakLength = 0;
        bool hasAddress = false, hasPrimaryDns = false, hasSecondaryDns = false;

        for (int offset = 0; offset < body.Length;)
        {
            if (body.Length - offset < 2) return null;
            byte type = body[offset];
            int length = body[offset + 1];
            if (length < 2 || length > body.Length - offset) return null;
            var option = body.Slice(offset, length);
            offset += length;

            byte[]? expected;
            switch (type)
            {
                case IpAddress:
                    if (hasAddress || length != 6) return null;
                    hasAddress = true;
                    expected = peerAddress;
                    break;
                case PrimaryDns:
                    if (hasPrimaryDns || length != 6) return null;
                    hasPrimaryDns = true;
                    expected = primaryDns;
                    break;
                case SecondaryDns:
                    if (hasSecondaryDns || length != 6) return null;
                    hasSecondaryDns = true;
                    expected = secondaryDns;
                    break;
                default:
                    expected = null;
                    break;
            }
            if (expected is null)
            {
                option.CopyTo(reject[rejectLength..]);
                rejectLength += length;
            }
            else if (!option[2..].SequenceEqual(expected))
            {
                WriteAddress(nak[nakLength..], type, expected);
                nakLength += 6;
            }
        }

        if (rejectLength != 0)
            return Reply(ConfigureReject, packet[1], reject[..rejectLength]);
        if (!hasAddress)
        {
            // RFC 1661 permits appending a required, omitted option to a Nak.
            WriteAddress(nak[nakLength..], IpAddress, peerAddress);
            nakLength += 6;
        }
        return nakLength != 0
            ? Reply(ConfigureNak, packet[1], nak[..nakLength])
            : Reply(ConfigureAck, packet[1], body);
    }

    private static bool TryBody(ReadOnlySpan<byte> packet, byte expectedCode, out ReadOnlySpan<byte> body)
    {
        body = default;
        if (packet.Length is < HeaderLength or > MaximumPacketLength || packet[0] != expectedCode)
            return false;
        int length = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
        if (length < HeaderLength || length > packet.Length) return false;
        body = packet.Slice(HeaderLength, length - HeaderLength);
        return true;
    }

    private static PppIpcpReply Reply(byte code, byte identifier, ReadOnlySpan<byte> body)
    {
        var result = Packet(code, identifier, body.Length);
        body.CopyTo(result.AsSpan(HeaderLength));
        return new(result, code == ConfigureAck);
    }

    private static byte[] Packet(byte code, byte identifier, int bodyLength)
    {
        var result = new byte[HeaderLength + bodyLength];
        result[0] = code;
        result[1] = identifier;
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(2), (ushort)result.Length);
        return result;
    }

    private static void WriteAddress(Span<byte> option, byte type, byte[] address)
    {
        option[0] = type;
        option[1] = 6;
        address.CopyTo(option[2..]);
    }

    private static byte[] ReadUsableIpv4(IPAddress address, string parameter)
    {
        ArgumentNullException.ThrowIfNull(address, parameter);
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("A usable IPv4 address is required.", parameter);
        var octets = address.GetAddressBytes();
        if (octets[0] is 0 or 127 or >= 224)
            throw new ArgumentException("A usable IPv4 address is required.", parameter);
        return octets;
    }
}
