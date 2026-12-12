using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Kermaria.NativeVpn.WireGuard;

// wireguard-nt api/wireguard.h, blob f5fc52895e911b3e763954fb755990f6219ede19.
// Explicit sizes include the header's ALIGNED(8) tail padding.
[StructLayout(LayoutKind.Explicit, Size = 80, Pack = 8)]
public unsafe struct WireGuardInterfaceNative
{
    [FieldOffset(0)] public uint Flags;
    [FieldOffset(4)] public ushort ListenPort;
    [FieldOffset(6)] public fixed byte PrivateKey[32];
    [FieldOffset(38)] public fixed byte PublicKey[32];
    [FieldOffset(72)] public uint PeersCount;
}

[StructLayout(LayoutKind.Explicit, Size = 136, Pack = 8)]
public unsafe struct WireGuardPeerNative
{
    [FieldOffset(0)] public uint Flags;
    [FieldOffset(4)] public uint Reserved;
    [FieldOffset(8)] public fixed byte PublicKey[32];
    [FieldOffset(40)] public fixed byte PresharedKey[32];
    [FieldOffset(72)] public ushort PersistentKeepalive;
    [FieldOffset(76)] public fixed byte Endpoint[28];
    [FieldOffset(104)] public ulong TxBytes;
    [FieldOffset(112)] public ulong RxBytes;
    [FieldOffset(120)] public ulong LastHandshake;
    [FieldOffset(128)] public uint AllowedIpsCount;
}

[StructLayout(LayoutKind.Explicit, Size = 24, Pack = 8)]
public unsafe struct WireGuardAllowedIpNative
{
    [FieldOffset(0)] public fixed byte Address[16];
    [FieldOffset(16)] public ushort AddressFamily;
    [FieldOffset(18)] public byte Cidr;
    [FieldOffset(20)] public uint Flags;
}

public static class WireGuardObservationParser
{
    internal static NativeObservation ParseConfigured(ReadOnlySpan<byte> buffer, ReadOnlySpan<byte> expectedPeer,
        uint interfaceIndex, string localAddress, DateTimeOffset now, TimeSpan maximumAge,
        IReadOnlyList<WireGuardAllowedIp> expectedAllowedIps)
    {
        var observation = Parse(buffer, expectedPeer, interfaceIndex, localAddress, now, maximumAge);
        // GetConfiguration can enumerate prefixes in a different order than SetConfiguration.
        // Match the exact set on every observation, including the pre-handshake bootstrap.
        var peer = MemoryMarshal.Read<WireGuardPeerNative>(buffer[80..]);
        if ((peer.Flags & 1) == 0 || !CryptographicOperations.FixedTimeEquals(buffer.Slice(88, 32), expectedPeer) ||
            expectedAllowedIps.Count is < 1 or > 256 || peer.AllowedIpsCount != expectedAllowedIps.Count)
            throw new InvalidDataException("Le pair ou les préfixes WireGuard diffèrent du profil.");

        var remaining = new HashSet<WireGuardAllowedIp>(expectedAllowedIps);
        for (int offset = 216; offset < buffer.Length; offset += 24)
        {
            var row = MemoryMarshal.Read<WireGuardAllowedIpNative>(buffer[offset..]);
            if (row.AddressFamily != 2 || row.Flags != 0 ||
                !remaining.Remove(new WireGuardAllowedIp(new System.Net.IPAddress(buffer.Slice(offset, 4)), row.Cidr)))
                throw new InvalidDataException("Préfixe WireGuard absent, modifié ou dupliqué.");
        }
        return observation;
    }

    /// <summary>Parse an exact one-peer driver response, including all trailing allowed IPs.</summary>
    public static unsafe NativeObservation Parse(ReadOnlySpan<byte> buffer, ReadOnlySpan<byte> expectedPeer,
        uint interfaceIndex, string? localAddress, DateTimeOffset now, TimeSpan maximumAge)
    {
        if (expectedPeer.Length != 32 || maximumAge <= TimeSpan.Zero) throw new ArgumentException("Paramètres d'observation invalides.");
        if (buffer.Length < 80 + 136) throw new InvalidDataException("Réponse WireGuard tronquée.");
        var header = MemoryMarshal.Read<WireGuardInterfaceNative>(buffer);
        if (header.PeersCount != 1) throw new InvalidDataException("Nombre de pairs inattendu.");
        var peer = MemoryMarshal.Read<WireGuardPeerNative>(buffer[80..]);
        if (peer.AllowedIpsCount > 256 || (ulong)buffer.Length != 216UL + 24UL * peer.AllowedIpsCount)
            throw new InvalidDataException("Liste des préfixes WireGuard invalide.");
        bool matches = CryptographicOperations.FixedTimeEquals(buffer.Slice(88, 32), expectedPeer);
        DateTimeOffset? handshake = null;
        if (peer.LastHandshake != 0 && peer.LastHandshake <= long.MaxValue)
        {
            try { handshake = DateTimeOffset.FromFileTime((long)peer.LastHandshake); }
            catch (ArgumentOutOfRangeException) { }
        }
        bool recent = handshake.HasValue && handshake <= now && now - handshake <= maximumAge;
        bool negotiated = matches && recent && (peer.Flags & 1) != 0;
        return new NativeObservation(NativeProtocolIds.WireGuard, negotiated, interfaceIndex, localAddress,
            matches ? peer.TxBytes : 0, matches ? peer.RxBytes : 0, matches ? handshake : null,
            negotiated ? "negotiated" : matches ? "waiting_handshake" : "unexpected_peer");
    }
}
