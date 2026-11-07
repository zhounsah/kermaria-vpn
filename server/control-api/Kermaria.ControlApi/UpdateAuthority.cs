using System.Security.Cryptography;
using System.Text.Json;

// Contrat local de préparation : aucune publication réseau ni installation implicite.
public sealed record UpdatePackage(string Version, long Sequence, string Sha256, long Size, string Signature, bool Revoked);
public sealed record UpdateCatalog(string Organization, long Revision, DateTimeOffset ExpiresAt, UpdatePackage[] Packages);
public sealed record SignedUpdateCatalog(string Payload, string Signature);
public sealed record UpdateRollout(string Organization, string Version, string[] Clients, DateTimeOffset NotBefore, int BatchSize, int IntervalMinutes);

public static class UpdateAuthority
{
    private const long MaxPackageBytes = 1024L * 1024 * 1024;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 8 };
    private static bool ValidVersion(string? value) => value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-');
    // Format produit identique au client ; indépendant de la version MSI.
    private static bool ValidProductVersion(string value) {
        var parts = value.Split("-rc.", StringSplitOptions.None);
        if (parts.Length is < 1 or > 2) return false;
        var core = parts[0].Split('.');
        static bool Number(string text, out int n) {
            n = 0;
            return text.Length > 0 && (text.Length == 1 || text[0] != '0') && text.All(char.IsAsciiDigit) &&
                int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out n);
        }
        return core.Length == 3 && Number(core[0], out _) && Number(core[1], out _) && Number(core[2], out _) &&
            (parts.Length == 1 || (Number(parts[1], out var rc) && rc > 0));
    }
    private static bool ValidHash(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static byte[] Decode(string? value, int max) {
        if (value is null || value.Length > max || value.Any(char.IsWhiteSpace)) throw new InvalidDataException("Encodage invalide.");
        try { var bytes = Convert.FromBase64String(value); if (Convert.ToBase64String(bytes) != value) throw new InvalidDataException("Encodage non canonique."); return bytes; }
        catch (FormatException e) { throw new InvalidDataException("Encodage invalide.", e); }
    }
    private static void RequireKey(ECDsa key) {
        if (key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new InvalidDataException("Clé P-256 requise.");
    }
    private static bool ValidPackage(UpdatePackage? p) => p is not null && ValidVersion(p.Version) && p.Sequence > 0 && ValidHash(p.Sha256) && p.Size is > 0 and <= MaxPackageBytes && p.Signature is { Length: > 0 and <= 128 };
    private static void NoDuplicates(JsonElement element) {
        if (element.ValueKind == JsonValueKind.Object) {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject()) {
                if (!names.Add(property.Name)) throw new InvalidDataException("Propriété JSON dupliquée.");
                NoDuplicates(property.Value);
            }
        } else if (element.ValueKind == JsonValueKind.Array) {
            foreach (var item in element.EnumerateArray()) NoDuplicates(item);
        }
    }
    public static SignedUpdateCatalog Sign(UpdateCatalog catalog, ECDsa signingKey, DateTimeOffset now) {
        RequireKey(signingKey); Validate(catalog, now);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(catalog, Json);
        return new(Convert.ToBase64String(bytes), Convert.ToBase64String(signingKey.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }
    public static UpdateCatalog Verify(SignedUpdateCatalog envelope, ECDsa publicKey, string organization, long minimumRevision, DateTimeOffset now) {
        RequireKey(publicKey);
        var bytes = Decode(envelope.Payload, 180000); var signature = Decode(envelope.Signature, 128);
        if (signature.Length != 64 || !publicKey.VerifyData(bytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new InvalidDataException("Signature du catalogue invalide.");
        UpdateCatalog value;
        try { using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 }); NoDuplicates(document.RootElement); value = JsonSerializer.Deserialize<UpdateCatalog>(bytes, Json) ?? throw new InvalidDataException("Catalogue vide."); }
        catch (JsonException e) { throw new InvalidDataException("Catalogue invalide.", e); }
        Validate(value, now);
        if (value.Organization != organization || value.Revision < minimumRevision) throw new InvalidDataException("Organisation ou révision invalide.");
        return value;
    }
    private static void Validate(UpdateCatalog? c, DateTimeOffset now) {
        if (c is null || !LabSettings.ValidId(c.Organization ?? "") || c.Revision <= 0 || c.ExpiresAt <= now || c.ExpiresAt > now.AddDays(30) || c.Packages is null || c.Packages.Length is < 1 or > 256 || c.Packages.Any(p => !ValidPackage(p)) || c.Packages.Select(p => p.Version).Distinct(StringComparer.Ordinal).Count() != c.Packages.Length || c.Packages.Select(p => p.Sequence).Distinct().Count() != c.Packages.Length) throw new InvalidDataException("Catalogue invalide ou expiré.");
    }
    public static void VerifyPackage(Stream source, UpdatePackage package, ECDsa packageKey) {
        RequireKey(packageKey);
        if (!ValidPackage(package) || package.Revoked || !source.CanRead) throw new InvalidDataException("Paquet interdit.");
        var signature = Decode(package.Signature, 128);
        if (signature.Length != 64) throw new InvalidDataException("Signature du paquet invalide.");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[65536]; long length = 0; int count;
        while ((count = source.Read(buffer, 0, buffer.Length)) != 0) { length += count; if (length > package.Size) throw new InvalidDataException("Paquet trop long."); hash.AppendData(buffer, 0, count); }
        var digest = hash.GetHashAndReset();
        if (length != package.Size || !CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(package.Sha256)) || !packageKey.VerifyHash(digest, signature, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new InvalidDataException("Intégrité ou signature du paquet invalide.");
    }
    // Prépare uniquement une enveloppe : l'appelant doit authentifier et autoriser le poste,
    // vérifier le catalogue, conserver l'état anti-rejeu et confirmer le paquet avant publication.
    public static SignedUpdateCatalog CreateDeployment(UpdateCatalog catalog, UpdateRollout rollout, string client,
        long installedSequence, long orderSequence, Guid deploymentId, Uri packageUri,
        DateTimeOffset now, DateTimeOffset expiresAt, ECDsa signingKey) {
        RequireKey(signingKey);
        if (orderSequence <= 0 || deploymentId == Guid.Empty || !IsEligible(rollout, catalog, client, installedSequence, now) ||
            expiresAt <= now || expiresAt > catalog.ExpiresAt || !packageUri.IsAbsoluteUri || packageUri.Scheme != Uri.UriSchemeHttps ||
            packageUri.UserInfo.Length != 0 || packageUri.Fragment.Length != 0 || !ValidProductVersion(rollout.Version))
            throw new InvalidDataException("Ordre de mise à jour invalide.");
        var package = catalog.Packages.Single(p => p.Version == rollout.Version);
        var payload = JsonSerializer.SerializeToUtf8Bytes(new {
            schema = "kermaria-update-deployment-v1", clientId = client, deploymentId = deploymentId.ToString("D"),
            sequence = orderSequence, version = package.Version, notBefore = now, expiresAt, revoked = false,
            package = new { url = packageUri.AbsoluteUri, size = package.Size, sha256 = package.Sha256, signature = package.Signature }
        }, Json);
        return new(Convert.ToBase64String(payload), Convert.ToBase64String(signingKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)));
    }
    // Ordre stable explicite ; ce calcul ne constitue pas une preuve de livraison ou d'installation.
    public static bool IsEligible(UpdateRollout rollout, UpdateCatalog catalog, string client, long installedSequence, DateTimeOffset now) {
        if (rollout is null || catalog is null || rollout.Organization != catalog.Organization || !LabSettings.ValidId(rollout.Organization ?? "") || !ValidVersion(rollout.Version) || rollout.Clients is null || rollout.Clients.Length is < 1 or > 10000 || rollout.Clients.Any(x => !LabSettings.ValidId(x ?? "")) || rollout.Clients.Distinct(StringComparer.Ordinal).Count() != rollout.Clients.Length || rollout.BatchSize is < 1 or > 10000 || rollout.IntervalMinutes is < 1 or > 10080 || installedSequence < 0 || catalog.ExpiresAt <= now) return false;
        try { Validate(catalog, now); } catch (InvalidDataException) { return false; }
        var package = catalog.Packages.SingleOrDefault(p => p.Version == rollout.Version);
        var index = Array.IndexOf(rollout.Clients, client);
        if (package is null || package.Revoked || package.Sequence <= installedSequence || index < 0 || now < rollout.NotBefore) return false;
        return (now - rollout.NotBefore).TotalMinutes >= (long)(index / rollout.BatchSize) * rollout.IntervalMinutes;
    }
}
