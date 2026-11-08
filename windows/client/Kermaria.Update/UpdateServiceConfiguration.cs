using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

public sealed record UpdateServiceConfiguration(string Schema, string ClientId, string Origin, string Endpoint,
    string ClientCertificateSha256, string CodeSignerCertificateSha256, string MetadataPublicKey, string PackagePublicKey, int PollIntervalSeconds,
    string? DeploymentScope = null)
{
    private static readonly AsyncLocal<(string Directory, string CertificateSha256)?> CandidateContext = new();
    internal static (string Directory, string CertificateSha256)? CurrentCandidate => CandidateContext.Value;
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = false,
        RespectRequiredConstructorParameters = true, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 4
    };

    // Called with a fixed, administrator-provisioned directory by the service.
    public static UpdateServiceConfiguration Load(string directory) => Load(directory, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);

    internal static UpdateServiceConfiguration Load(string directory, Action<string> checkDirectory, Action<string> checkFile)
    {
        checkDirectory(directory);
        string path = Path.Combine(directory, "update-config.json");
        checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 16384) throw new InvalidDataException("Taille de configuration invalide");
        using var json = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 4 });
        UpdateMetadata.NoDuplicates(json.RootElement);
        var config = json.Deserialize<UpdateServiceConfiguration>(Options) ?? throw new InvalidDataException("Configuration vide");
        config.Validate();
        if (config.DeploymentScope == "PREPRODUCTION_CANDIDATE")
            CandidateContext.Value = (Path.GetFullPath(directory), config.ClientCertificateSha256);
        return config;
    }

    private void Validate()
    {
        if (Schema != "kermaria-update-config-v1" || DeploymentScope is not (null or "PREPRODUCTION_CANDIDATE") || ClientId is null || ClientId.Length is < 1 or > 128 ||
            !ClientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ||
            ClientCertificateSha256 is null || ClientCertificateSha256.Length != 64 || !ClientCertificateSha256.All(Uri.IsHexDigit) ||
            CodeSignerCertificateSha256 is null || CodeSignerCertificateSha256.Length != 64 || !CodeSignerCertificateSha256.All(Uri.IsHexDigit) ||
            PollIntervalSeconds is < 60 or > 86400 || !Uri.TryCreate(Origin, UriKind.Absolute, out var origin) ||
            origin.Scheme != Uri.UriSchemeHttps || origin.AbsolutePath != "/" || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0 ||
            !Uri.TryCreate(Endpoint, UriKind.Absolute, out var endpoint) || endpoint.Scheme != Uri.UriSchemeHttps ||
            endpoint.UserInfo.Length != 0 || endpoint.Fragment.Length != 0 || endpoint.IdnHost != origin.IdnHost || endpoint.Port != origin.Port)
            throw new InvalidDataException("Configuration de mise à jour invalide");
        using var metadataKey = ImportKey(MetadataPublicKey);
        using var packageKey = ImportKey(PackagePublicKey);
    }

    public static ECDsa ImportKey(string encoded)
    {
        if (encoded is null || encoded.Length is < 1 or > 1024) throw new InvalidDataException("Clé publique absente");
        byte[] bytes;
        try { bytes = Convert.FromBase64String(encoded); }
        catch (FormatException e) { throw new InvalidDataException("Clé publique invalide", e); }
        if (Convert.ToBase64String(bytes) != encoded) throw new InvalidDataException("Clé publique non canonique");
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(bytes, out var read);
            if (read != bytes.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new InvalidDataException("Clé P-256 requise");
            return key;
        }
        catch { key.Dispose(); throw; }
    }
}
