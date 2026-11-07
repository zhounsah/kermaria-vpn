using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.Update;

// This is a proposed wire format. It does not authorize installation.
public sealed record Package(string Url, long Size, string Sha256, string Signature);
public sealed record Deployment(string Schema, string ClientId, string DeploymentId, long Sequence, long PackageSequence,
    string Version, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, bool Revoked, Package Package);

public static class UpdateMetadata
{
    public const int MaxEnvelopeBytes = 64 * 1024;
    public const long MaxPackageBytes = 2L * 1024 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    public static Deployment Verify(ReadOnlySpan<byte> envelopeBytes, ECDsa trustedKey, string clientId,
        long lastSequence, DateTimeOffset now, Uri serverOrigin)
    {
        if (envelopeBytes.Length is 0 or > MaxEnvelopeBytes || trustedKey.KeySize != 256 ||
            trustedKey.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            string.IsNullOrWhiteSpace(clientId) || lastSequence < 0 || !IsOrigin(serverOrigin))
            throw new InvalidDataException("Paramètres de validation invalides");
        using var envelope = JsonDocument.Parse(envelopeBytes.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
        NoDuplicates(envelope.RootElement);
        var root = envelope.RootElement;
        if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 2 ||
            !root.TryGetProperty("payload", out var body) || !root.TryGetProperty("signature", out var sig) ||
            body.ValueKind != JsonValueKind.String || sig.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Enveloppe invalide");
        byte[] payload, signature;
        try { payload = Convert.FromBase64String(body.GetString()!); signature = Convert.FromBase64String(sig.GetString()!); }
        catch (FormatException e) { throw new InvalidDataException("Encodage invalide", e); }
        if (payload.Length is 0 or > MaxEnvelopeBytes || signature.Length != 64 ||
            !trustedKey.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature invalide");
        using var document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 8 });
        NoDuplicates(document.RootElement);
        var deployment = JsonSerializer.Deserialize<Deployment>(payload, JsonOptions) ?? throw new InvalidDataException("Payload absent");
        if (deployment.Schema != "kermaria-update-deployment-v2" || deployment.ClientId != clientId ||
            !Guid.TryParseExact(deployment.DeploymentId, "D", out _) || deployment.Sequence <= lastSequence || deployment.PackageSequence <= 0 || deployment.Sequence < deployment.PackageSequence ||
            !ProductVersion.TryParse(deployment.Version, out _) ||
            deployment.Revoked || deployment.NotBefore >= deployment.ExpiresAt || now < deployment.NotBefore || now >= deployment.ExpiresAt ||
            deployment.Package is null || deployment.Package.Size is <= 0 or > MaxPackageBytes ||
            deployment.Package.Sha256 is null || deployment.Package.Sha256.Length != 64 ||
            !deployment.Package.Sha256.All(Uri.IsHexDigit) ||
            string.IsNullOrEmpty(deployment.Package.Signature) || deployment.Package.Signature.Length > 128 ||
            !Uri.TryCreate(deployment.Package.Url, UriKind.Absolute, out var packageUri) ||
            packageUri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(packageUri.UserInfo) ||
            !string.IsNullOrEmpty(packageUri.Fragment) || packageUri.IdnHost != serverOrigin.IdnHost || packageUri.Port != serverOrigin.Port)
            throw new InvalidDataException("Déploiement refusé");
        return deployment;
    }

    // For reporting an already reserved transaction only; never use this to authorize installation.
    internal static Deployment VerifyHistorical(byte[] envelope, ECDsa key, string clientId, long sequence, Uri origin)
    {
        if (sequence <= 0 || envelope.Length is 0 or > MaxEnvelopeBytes) throw new InvalidDataException("Ordre historique invalide");
        using var outer = JsonDocument.Parse(envelope); NoDuplicates(outer.RootElement);
        if (outer.RootElement.ValueKind != JsonValueKind.Object || !outer.RootElement.TryGetProperty("payload", out var value) || value.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Ordre historique invalide");
        byte[] body;
        try { body = Convert.FromBase64String(value.GetString()!); }
        catch (FormatException e) { throw new InvalidDataException("Ordre historique invalide", e); }
        if (body.Length is 0 or > MaxEnvelopeBytes) throw new InvalidDataException("Ordre historique invalide");
        using var inner = JsonDocument.Parse(body); NoDuplicates(inner.RootElement);
        if (inner.RootElement.ValueKind != JsonValueKind.Object || !inner.RootElement.TryGetProperty("notBefore", out var before) ||
            before.ValueKind != JsonValueKind.String || !before.TryGetDateTimeOffset(out var time))
            throw new InvalidDataException("Date historique invalide");
        return Verify(envelope, key, clientId, sequence - 1, time, origin);
    }

    private static bool IsOrigin(Uri uri) => uri.IsAbsoluteUri && uri.Scheme == Uri.UriSchemeHttps &&
        string.IsNullOrEmpty(uri.UserInfo) && uri.AbsolutePath == "/" && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment);

    internal static void NoDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidDataException("Propriété JSON dupliquée");
                NoDuplicates(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) NoDuplicates(item);
    }
}
