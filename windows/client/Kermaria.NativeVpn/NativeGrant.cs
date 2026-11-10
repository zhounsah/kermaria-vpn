using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.NativeVpn;

public sealed record SignedNativeGrant(string Payload, string Signature);
public sealed record NativeGrant(string Schema, string Mode, Guid MachineId, string SubjectSid,
    string ProfileId, string Protocol, string Organization, string Hub, string ProfileSha256,
    long Revision, long Sequence, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt,
    string[] AllowedPrefixes);

public static class NativeGrantVerifier
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 8
    };

    public static NativeGrant Verify(SignedNativeGrant signed, string publicKey,
        Guid machineId, string sid, string profileId, string protocol, string profileHash, DateTimeOffset now)
    {
        if (signed.Payload is not { Length: > 0 and <= 32768 } || signed.Signature is not { Length: > 0 and <= 128 } ||
            publicKey is not { Length: > 0 and <= 2048 }) throw new InvalidDataException("Enveloppe native invalide");
        byte[] bytes = Convert.FromBase64String(signed.Payload), signature = Convert.FromBase64String(signed.Signature),
            spki = Convert.FromBase64String(publicKey);
        if (bytes.Length > 16384 || signature.Length != 64) throw new InvalidDataException("Taille native invalide");
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(spki, out int read);
        if (read != spki.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !key.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new CryptographicException("Signature native refusée");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        NoDuplicates(document.RootElement);
        var grant = document.Deserialize<NativeGrant>(Json) ?? throw new InvalidDataException("Droit natif absent");
        Validate(grant, now);
        if (grant.MachineId != machineId || grant.SubjectSid != sid || grant.ProfileId != profileId ||
            grant.Protocol != protocol || !string.Equals(grant.ProfileSha256, profileHash, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("Droit natif lié à une autre identité ou configuration");
        return grant;
    }

    public static SignedNativeGrant Sign(NativeGrant grant, ECDsa key, DateTimeOffset now)
    {
        Validate(grant, now);
        if (key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new CryptographicException("Clé P-256 requise");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(grant, Json);
        return new(Convert.ToBase64String(body), Convert.ToBase64String(key.SignData(body, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }

    public static void Validate(NativeGrant grant, DateTimeOffset now)
    {
        if (grant.Schema != "kermaria-native-grant-v1" || grant.Mode != "LAB_ONLY" || grant.MachineId == Guid.Empty ||
            grant.SubjectSid is not { Length: > 0 and <= 184 } || !grant.SubjectSid.StartsWith("S-1-5-", StringComparison.Ordinal) ||
            grant.SubjectSid.Any(c => !char.IsAsciiDigit(c) && c is not ('S' or '-')) ||
            grant.SubjectSid is "S-1-5-4" or "S-1-5-11" ||
            !Id(grant.ProfileId) || !Id(grant.Organization) || !Id(grant.Hub) ||
            grant.Protocol is not ("ikev2" or "l2tp_ipsec" or "wireguard") ||
            grant.ProfileSha256 is not { Length: 64 } || !grant.ProfileSha256.All(c => char.IsAsciiHexDigitUpper(c) || char.IsAsciiDigit(c)) ||
            grant.Revision <= 0 || grant.Sequence <= 0 || grant.NotBefore.Offset != TimeSpan.Zero || grant.ExpiresAt.Offset != TimeSpan.Zero ||
            grant.NotBefore >= grant.ExpiresAt || grant.ExpiresAt - grant.NotBefore > TimeSpan.FromMinutes(15) || now < grant.NotBefore || now >= grant.ExpiresAt ||
            grant.AllowedPrefixes is not { Length: > 0 and <= 32 } || grant.AllowedPrefixes.Distinct(StringComparer.Ordinal).Count() != grant.AllowedPrefixes.Length)
            throw new InvalidDataException("Droit natif incohérent ou expiré");
        foreach (string prefix in grant.AllowedPrefixes) ValidatePrefix(prefix);
        var networks = grant.AllowedPrefixes.Select(IPNetwork.Parse).ToArray();
        for (int a = 0; a < networks.Length; a++)
            for (int b = 0; b < a; b++)
                if (networks[a].Contains(networks[b].BaseAddress) || networks[b].Contains(networks[a].BaseAddress))
                    throw new InvalidDataException("Préfixes natifs superposés");
    }

    public static void ValidatePrefix(string prefix)
    {
        if (!IPNetwork.TryParse(prefix, out var network) || network.BaseAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            network.ToString() != prefix || network.PrefixLength is < 8 or > 32)
            throw new InvalidDataException("Préfixe privé canonique requis");
        var b = network.BaseAddress.GetAddressBytes();
        if (!(b[0] == 10 && network.PrefixLength >= 8 || b[0] == 172 && b[1] is >= 16 and <= 31 && network.PrefixLength >= 12 ||
            b[0] == 192 && b[1] == 168 && network.PrefixLength >= 16))
            throw new InvalidDataException("Préfixe natif hors espace privé");
    }

    public static void NoDuplicates(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!seen.Add(property.Name)) throw new InvalidDataException("Champ natif dupliqué");
                NoDuplicates(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray()) NoDuplicates(child);
    }

    private static bool Id(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
