using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.NetworkAccess;

/// <summary>Private IPv4 transit granted to exactly one commercial KVP4 L3 session.</summary>
public sealed record PasswordNetworkGrant(string Schema, string Organization, string Hub, byte[] SubjectHash,
    byte[] Generation, byte[] Nonce, ulong Revision, uint Port, ushort Vlan, string LocalIp, string GatewayIp,
    string LocalMac, string GatewayMac, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, string[] Routes,
    PasswordNetworkDns[] Dns);

public sealed record PasswordNetworkDns(string Suffix, string[] Servers);

/// <summary>Expected coordinates from the reviewed profile and the current authenticated KVA4 response.</summary>
public sealed record PasswordNetworkGrantBinding(string Organization, string Hub, byte[] SubjectHash,
    byte[] Generation, byte[] Nonce, ulong Revision, uint Port, ushort Vlan, string LocalIp, string GatewayIp,
    string LocalMac, string GatewayMac, DateTimeOffset SessionExpiresAt);

public static class PasswordNetworkGrantVerifier
{
    public const string Schema = "kermaria-vpn-network-grant-v2";

    public static void ValidateAnchor(string spki)
    {
        if (spki is not { Length: > 0 and <= 256 })
            throw new InvalidDataException("Ancre du droit réseau Password invalide");
        byte[] bytes = Convert.FromBase64String(spki);
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(bytes, out int used);
        if (used != bytes.Length || Convert.ToBase64String(bytes) != spki ||
            key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new CryptographicException("Ancre P-256 du droit réseau Password invalide");
    }

    public static SignedNetworkGrant Sign(PasswordNetworkGrant grant, ECDsa key, DateTimeOffset now)
    {
        Validate(grant, now);
        var envelope = ManagedNativeContract.Sign(grant, key);
        return new(envelope.Payload, envelope.Signature);
    }

    public static PasswordNetworkGrant Verify(SignedNetworkGrant envelope, string spki,
        PasswordNetworkGrantBinding expected, DateTimeOffset now)
    {
        ValidateAnchor(spki);
        if (envelope.Payload is not { Length: > 0 and <= 8192 })
            throw new InvalidDataException("Enveloppe du droit réseau Password hors limite");
        PasswordNetworkGrant grant;
        try { grant = ManagedNativeContract.Verify<PasswordNetworkGrant>(new(envelope.Payload, envelope.Signature), spki); }
        catch (JsonException error) { throw new InvalidDataException("Structure du droit réseau Password invalide", error); }
        Validate(grant, now);
        if (grant.Organization != expected.Organization || grant.Hub != expected.Hub ||
            grant.Revision != expected.Revision || grant.Port != expected.Port || grant.Vlan != expected.Vlan ||
            grant.LocalIp != expected.LocalIp || grant.GatewayIp != expected.GatewayIp ||
            !string.Equals(grant.LocalMac, expected.LocalMac, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(grant.GatewayMac, expected.GatewayMac, StringComparison.OrdinalIgnoreCase) ||
            grant.ExpiresAt > expected.SessionExpiresAt ||
            !CryptographicOperations.FixedTimeEquals(grant.SubjectHash, expected.SubjectHash) ||
            !CryptographicOperations.FixedTimeEquals(grant.Generation, expected.Generation) ||
            !CryptographicOperations.FixedTimeEquals(grant.Nonce, expected.Nonce))
            throw new InvalidDataException("Droit réseau Password lié à une autre admission");
        return grant;
    }

    public static void CheckLifetime(PasswordNetworkGrant grant, DateTimeOffset now)
    {
        if (grant.NotBefore.Offset != TimeSpan.Zero || grant.ExpiresAt.Offset != TimeSpan.Zero ||
            grant.NotBefore >= grant.ExpiresAt || grant.ExpiresAt - grant.NotBefore > TimeSpan.FromMinutes(15) ||
            now < grant.NotBefore || now >= grant.ExpiresAt)
            throw new InvalidDataException("Droit réseau Password expiré ou durée incohérente");
    }

    private static void Validate(PasswordNetworkGrant grant, DateTimeOffset now)
    {
        CheckLifetime(grant, now);
        if (grant.Schema != Schema || !ManagedNativeContract.Id(grant.Organization) || !ManagedNativeContract.Id(grant.Hub) ||
            grant.Revision == 0 || grant.Port == 0 || grant.Vlan is < 1 or > 4094 ||
            !Nonzero(grant.SubjectHash, 32) || !Nonzero(grant.Generation, 16) || !Nonzero(grant.Nonce, 16))
            throw new InvalidDataException("Périmètre du droit réseau Password invalide");

        var local = NetworkGrantVerifier.Prefix(grant.LocalIp + "/32").BaseAddress;
        var gateway = NetworkGrantVerifier.Prefix(grant.GatewayIp + "/32").BaseAddress;
        byte[] a = local.GetAddressBytes(), b = gateway.GetAddressBytes();
        if (!a.AsSpan(0, 3).SequenceEqual(b.AsSpan(0, 3)) || (a[3] & 0xfc) != (b[3] & 0xfc) ||
            (a[3] & 3) is 0 or 3 || (b[3] & 3) is 0 or 3 || local.Equals(gateway) ||
            NetworkGrantVerifier.Mac(grant.LocalMac).AsSpan().SequenceEqual(NetworkGrantVerifier.Mac(grant.GatewayMac)))
            throw new InvalidDataException("Paire /30 du droit réseau Password invalide");

        if (grant.Routes is not { Length: > 0 and <= 32 })
            throw new InvalidDataException("Routes du droit réseau Password absentes ou hors limite");
        var routes = grant.Routes.Select(NetworkGrantVerifier.Prefix).ToArray();
        for (int i = 0; i < routes.Length; i++)
        {
            if (routes[i].Contains(local) || routes[i].Contains(gateway))
                throw new InvalidDataException("Route du droit réseau Password recouvrant le lien Wintun");
            for (int j = 0; j < i; j++)
                if (routes[i].Contains(routes[j].BaseAddress) || routes[j].Contains(routes[i].BaseAddress))
                    throw new InvalidDataException("Routes du droit réseau Password superposées");
        }
        if (grant.Dns is null || grant.Dns.Length > 16)
            throw new InvalidDataException("Droits DNS Password absents ou hors limite");
        var scopes = new List<string>();
        foreach (var dns in grant.Dns)
        {
            if (dns is null || !ValidSuffix(dns.Suffix) || dns.Servers is not { Length: >= 1 and <= 4 } ||
                dns.Servers.Distinct(StringComparer.Ordinal).Count() != dns.Servers.Length ||
                scopes.Any(scope => scope == dns.Suffix || scope.EndsWith("." + dns.Suffix, StringComparison.Ordinal) ||
                    dns.Suffix.EndsWith("." + scope, StringComparison.Ordinal)) ||
                dns.Servers.Select(server => NetworkGrantVerifier.Prefix(server + "/32").BaseAddress)
                    .Any(address => !routes.Any(route => route.Contains(address))))
                throw new InvalidDataException("Droits DNS Password hors des routes autorisées ou suffixes incompatibles");
            scopes.Add(dns.Suffix);
        }
    }

    private static bool ValidSuffix(string? suffix) => suffix is { Length: > 0 and <= 253 } &&
        suffix.Contains('.') && suffix == suffix.ToLowerInvariant() &&
        suffix.Split('.').All(label => label.Length is > 0 and <= 63 && !label.StartsWith('-') && !label.EndsWith('-') &&
            label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));

    private static bool Nonzero(byte[]? value, int length) =>
        value is not null && value.Length == length && value.Any(item => item != 0);
}
