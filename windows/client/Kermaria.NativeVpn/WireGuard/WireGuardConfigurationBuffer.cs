using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>Single-peer WireGuardNT buffer. Dispose clears all copied keys.</summary>
public sealed class WireGuardConfigurationBuffer : IDisposable
{
    private byte[]? buffer;
    public byte[] Bytes => buffer ?? throw new ObjectDisposedException(nameof(WireGuardConfigurationBuffer));

    public WireGuardConfigurationBuffer(WireGuardConfiguration configuration)
        : this(configuration, 0) { }

    internal WireGuardConfigurationBuffer(WireGuardConfiguration configuration, ushort listenPort)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        configuration.Validate();
        var result = new byte[checked(216 + configuration.AllowedIps.Count * 24)];
        try
        {
            // Interface: private key and replace peers.
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(0), (uint)(2 | 8 | (listenPort == 0 ? 0 : 4)));
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(4), listenPort);
            configuration.PrivateKey.CopyTo(result, 6);
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(72), 1);
            // Peer: public key, endpoint, keepalive and replace allowed IPs.
            uint flags = 1 | 4 | 8 | 32;
            if (configuration.PresharedKey is not null) flags |= 2;
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(80), flags);
            configuration.PeerPublicKey.CopyTo(result, 88);
            configuration.PresharedKey?.CopyTo(result, 120);
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(152), configuration.PersistentKeepaliveSeconds);
            // SOCKADDR_INET v4: family native endian, port network endian, address in wire order.
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(156), 2);
            BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(158), checked((ushort)configuration.Endpoint.Port));
            configuration.Endpoint.Address.GetAddressBytes().CopyTo(result, 160);
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(208), checked((uint)configuration.AllowedIps.Count));
            for (int i = 0; i < configuration.AllowedIps.Count; i++)
            {
                int offset = 216 + i * 24;
                var prefix = configuration.AllowedIps[i];
                prefix.Network.GetAddressBytes().CopyTo(result, offset);
                BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(offset + 16), 2);
                result[offset + 18] = prefix.PrefixLength;
            }
            buffer = result;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(result);
            throw;
        }
    }

    public void Dispose()
    {
        var previous = Interlocked.Exchange(ref buffer, null);
        if (previous is not null) CryptographicOperations.ZeroMemory(previous);
    }
}
