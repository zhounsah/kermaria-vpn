using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

[assembly: InternalsVisibleTo("TcpIngress.Tests")]

namespace Kermaria.TcpIngress;

internal sealed record ProxyProtocolV2Endpoints(IPEndPoint Source, IPEndPoint Destination);

internal static class ProxyProtocolV2
{
    // Maximum total header size, including the 16-byte fixed header.
    internal const int MaxHeaderLength = 512;
    private const int FixedLength = 16;
    private static ReadOnlySpan<byte> Signature => "\r\n\r\n\0\r\nQUIT\n"u8;

    internal static async ValueTask<ProxyProtocolV2Endpoints> ReadAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[FixedLength];
        await stream.ReadExactlyAsync(header, cancellationToken);
        if (!header.AsSpan(0, 12).SequenceEqual(Signature) || header[12] != 0x21)
            throw new InvalidDataException("Expected a PROXY protocol v2 PROXY header.");

        int addressLength = header[13] switch
        {
            0x11 => 4,
            0x21 => 16,
            _ => throw new InvalidDataException("Only TCP over IPv4 or IPv6 is supported.")
        };
        int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(14));
        if (payloadLength > MaxHeaderLength - FixedLength)
            throw new InvalidDataException("PROXY protocol header exceeds the size limit.");
        // TLVs are deliberately unsupported: no additional bytes may follow the address block.
        if (payloadLength != 2 * addressLength + 4)
            throw new InvalidDataException("Invalid address block length or unsupported TLV.");

        var payload = new byte[payloadLength];
        await stream.ReadExactlyAsync(payload, cancellationToken);
        var source = new IPAddress(payload.AsSpan(0, addressLength));
        var destination = new IPAddress(payload.AsSpan(addressLength, addressLength));
        int sourcePort = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2 * addressLength));
        int destinationPort = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2 * addressLength + 2));
        return new(new(source, sourcePort), new(destination, destinationPort));
    }

    internal static async ValueTask WriteAsync(Stream stream, ProxyProtocolV2Endpoints endpoints, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(endpoints.Source);
        ArgumentNullException.ThrowIfNull(endpoints.Destination);
        var source = endpoints.Source.Address;
        var destination = endpoints.Destination.Address;
        if (source.AddressFamily != destination.AddressFamily ||
            source.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("Source and destination must share an IPv4 or IPv6 address family.", nameof(endpoints));

        int addressLength = source.AddressFamily == AddressFamily.InterNetwork ? 4 : 16;
        int payloadLength = 2 * addressLength + 4;
        var header = new byte[FixedLength + payloadLength];
        Signature.CopyTo(header);
        header[12] = 0x21;
        header[13] = addressLength == 4 ? (byte)0x11 : (byte)0x21;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(14), (ushort)payloadLength);
        source.TryWriteBytes(header.AsSpan(FixedLength, addressLength), out _);
        destination.TryWriteBytes(header.AsSpan(FixedLength + addressLength, addressLength), out _);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(FixedLength + 2 * addressLength), (ushort)endpoints.Source.Port);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(FixedLength + 2 * addressLength + 2), (ushort)endpoints.Destination.Port);
        await stream.WriteAsync(header, cancellationToken);
    }
}
