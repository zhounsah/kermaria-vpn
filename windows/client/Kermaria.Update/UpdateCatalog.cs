using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record CatalogPackage(string Version, long Sequence, string Sha256, long Size, string Signature, bool Revoked);
internal sealed record VerifiedCatalog(string Organization, long Revision, DateTimeOffset ExpiresAt, CatalogPackage[] Packages);
internal static class UpdateCatalog
{
    internal const int MaxBytes = 192 * 1024;
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 8 };
    internal static VerifiedCatalog Verify(byte[] envelope, ECDsa key, string organization, DateTimeOffset now)
    {
        if (envelope.Length is 0 or > MaxBytes || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new InvalidDataException("Catalogue invalide");
        using var document = JsonDocument.Parse(envelope, new JsonDocumentOptions { MaxDepth = 8 });
        UpdateMetadata.NoDuplicates(document.RootElement);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 2 ||
            !root.TryGetProperty("payload", out var payload) || !root.TryGetProperty("signature", out var signature) ||
            payload.ValueKind != JsonValueKind.String || signature.ValueKind != JsonValueKind.String) throw new InvalidDataException("Enveloppe catalogue invalide");
        byte[] body, sig;
        try { body = Convert.FromBase64String(payload.GetString()!); sig = Convert.FromBase64String(signature.GetString()!); }
        catch (FormatException e) { throw new InvalidDataException("Encodage catalogue invalide", e); }
        if (body.Length is 0 or > 135000 || sig.Length != 64 ||
            Convert.ToBase64String(body) != payload.GetString() || Convert.ToBase64String(sig) != signature.GetString() ||
            !key.VerifyData(body, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature catalogue invalide");
        using var decoded = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 8 });
        UpdateMetadata.NoDuplicates(decoded.RootElement);
        var catalog = decoded.Deserialize<VerifiedCatalog>(Options) ?? throw new InvalidDataException("Catalogue absent");
        if (catalog.Organization != organization || string.IsNullOrWhiteSpace(organization) || catalog.Revision <= 0 ||
            catalog.ExpiresAt <= now || catalog.ExpiresAt > now.AddDays(30) || catalog.Packages is null || catalog.Packages.Length is < 1 or > 256 ||
            catalog.Packages.Any(p => p is null || !ProductVersion.TryParse(p.Version, out _) || p.Sequence <= 0 ||
                p.Size is <= 0 or > UpdateMetadata.MaxPackageBytes || p.Sha256 is null || p.Sha256.Length != 64 ||
                p.Sha256.Any(c => !(c is >= '0' and <= '9' or >= 'a' and <= 'f')) || string.IsNullOrEmpty(p.Signature) || p.Signature.Length > 128) ||
            catalog.Packages.Select(p => p.Version).Distinct(StringComparer.Ordinal).Count() != catalog.Packages.Length ||
            catalog.Packages.Select(p => p.Sequence).Distinct().Count() != catalog.Packages.Length)
            throw new InvalidDataException("Contenu catalogue invalide");
        return catalog;
    }
    internal static void RequirePackage(VerifiedCatalog catalog, Deployment order, DateTimeOffset now)
    {
        if (catalog.ExpiresAt <= now) throw new InvalidDataException("Catalogue expiré");
        var match = catalog.Packages.SingleOrDefault(p => p.Version == order.Version);
        if (match is null || match.Revoked || match.Sequence != order.PackageSequence || match.Size != order.Package.Size ||
            !string.Equals(match.Sha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase) || match.Signature != order.Package.Signature ||
            order.ExpiresAt > catalog.ExpiresAt) throw new InvalidDataException("Ordre absent du catalogue ou révoqué");
    }
}
