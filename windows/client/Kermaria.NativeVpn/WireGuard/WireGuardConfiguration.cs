using System.Net;
using System.Net.Sockets;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>IPv4 network in canonical form, restricted to RFC 1918 space.</summary>
public sealed record WireGuardAllowedIp(IPAddress Network, byte PrefixLength)
{
    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(Network);
        if (Network.AddressFamily != AddressFamily.InterNetwork || PrefixLength > 32)
            throw new ArgumentException("Un préfixe IPv4 est requis.");
        byte[] b = Network.GetAddressBytes();
        uint value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        uint mask = PrefixLength == 0 ? 0 : uint.MaxValue << (32 - PrefixLength);
        if ((value & mask) != value)
            throw new ArgumentException("Le préfixe doit désigner une adresse réseau canonique.");
        bool privateBlock = (PrefixLength >= 8 && b[0] == 10)
            || (PrefixLength >= 12 && b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (PrefixLength >= 16 && b[0] == 192 && b[1] == 168);
        if (!privateBlock) throw new ArgumentException("Le préfixe doit rester entièrement dans une plage privée RFC 1918.");
    }
}

/// <summary>Secrets belong to the caller and must not be logged or serialized.</summary>
public sealed class WireGuardConfiguration
{
    public required string LibraryPath { get; init; }
    public required byte[] LibrarySha256 { get; init; }
    public required byte[] PrivateKey { get; init; }
    public required byte[] PeerPublicKey { get; init; }
    public byte[]? PresharedKey { get; init; }
    public required IPEndPoint Endpoint { get; init; }
    public required IPAddress LocalAddress { get; init; }
    public required byte LocalPrefixLength { get; init; }
    public required IReadOnlyList<WireGuardAllowedIp> AllowedIps { get; init; }
    public ushort PersistentKeepaliveSeconds { get; init; }
    /// <summary>Trusted parent applies exactly the validated address/routes; disposal rolls them back.</summary>
    public required Func<uint, IDisposable> ConfigureNetwork { get; init; }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(LibraryPath) || !Path.IsPathFullyQualified(LibraryPath))
            throw new ArgumentException("Chemin absolu de la DLL requis.");
        CheckBytes(LibrarySha256, 32, nameof(LibrarySha256));
        CheckBytes(PrivateKey, 32, nameof(PrivateKey));
        CheckBytes(PeerPublicKey, 32, nameof(PeerPublicKey));
        if (PresharedKey is not null) CheckBytes(PresharedKey, 32, nameof(PresharedKey));
        ArgumentNullException.ThrowIfNull(Endpoint);
        var ip = Endpoint.Address;
        if (ip.AddressFamily != AddressFamily.InterNetwork || Endpoint.Port == 0 ||
            IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast) ||
            ip.GetAddressBytes()[0] >= 224 || ip.GetAddressBytes()[0] == 0 ||
            (ip.GetAddressBytes()[0] == 169 && ip.GetAddressBytes()[1] == 254))
            throw new ArgumentException("Endpoint IPv4 unicast requis.");
        ArgumentNullException.ThrowIfNull(LocalAddress);
        if (LocalAddress.AddressFamily != AddressFamily.InterNetwork || LocalPrefixLength is < 8 or > 32)
            throw new ArgumentException("Adresse locale IPv4 invalide.");
        byte[] local = LocalAddress.GetAddressBytes();
        if (!(local[0] == 10 || (local[0] == 172 && local[1] is >= 16 and <= 31) || (local[0] == 192 && local[1] == 168)))
            throw new ArgumentException("Adresse locale privée requise.");
        uint address = ((uint)local[0] << 24) | ((uint)local[1] << 16) | ((uint)local[2] << 8) | local[3];
        uint mask = uint.MaxValue << (32 - LocalPrefixLength);
        uint network = address & mask;
        new WireGuardAllowedIp(new IPAddress(new byte[] { (byte)(network >> 24), (byte)(network >> 16), (byte)(network >> 8), (byte)network }), LocalPrefixLength).Validate();
        if (PersistentKeepaliveSeconds > 3600) throw new ArgumentOutOfRangeException(nameof(PersistentKeepaliveSeconds));
        ArgumentNullException.ThrowIfNull(AllowedIps);
        if (AllowedIps.Count is < 1 or > 256) throw new ArgumentException("Entre 1 et 256 préfixes sont requis.");
        foreach (var prefix in AllowedIps) { ArgumentNullException.ThrowIfNull(prefix); prefix.Validate(); }
        ArgumentNullException.ThrowIfNull(ConfigureNetwork);
    }

    private static void CheckBytes(byte[]? bytes, int length, string name)
    {
        if (bytes is null || bytes.Length != length || Array.TrueForAll(bytes, b => b == 0))
            throw new ArgumentException("Valeur de 32 octets non nulle requise.", name);
    }
}
