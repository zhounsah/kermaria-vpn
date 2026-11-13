using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record CandidateTrustConfig(string Schema, string Scope, string IssuerSha256, string CrlUrl, string CheckpointDirectory,string? SourceDistributionPoint=null);

// The issuer DER is public. Protected configuration and checkpoint paths are checked for every use.
internal sealed class CandidateTrust
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 4
    };
    private readonly string directory, configPath, checkpointDirectory, statePath, pin, crlUrl;
    private readonly byte[] configHash, issuerDer;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly Func<X509Certificate2, byte[], string, string, string, CancellationToken, Task> verify;

    private CandidateTrust(string directory, CandidateTrustConfig config, byte[] configHash, byte[] issuerDer,
        Action<string> checkDirectory, Action<string> checkFile,
        Func<X509Certificate2, byte[], string, string, string, CancellationToken, Task> verify)
    {
        this.directory = directory; configPath = Path.Combine(directory, "candidate-trust.json");
        checkpointDirectory = Path.GetFullPath(config.CheckpointDirectory);
        statePath = Path.Combine(checkpointDirectory, "updater-crl.v1.json");
        pin = config.IssuerSha256.ToUpperInvariant(); crlUrl = config.CrlUrl;
        this.configHash = configHash; this.issuerDer = issuerDer;
        this.checkDirectory = checkDirectory; this.checkFile = checkFile; this.verify = verify;
    }

    internal static CandidateTrust? Load(string directory, UpdateServiceConfiguration service) =>
        Load(directory, service, ProtectedDirectory.Check, ProtectedDirectory.CheckFile, LoadIssuer,
            (leaf, issuer, pin, url, state, ct) => Kermaria.Crl.FreshCrlVerifier.VerifyLeafAsync(leaf, issuer, pin, url, state, TimeSpan.FromSeconds(10), ct),useSystemVerifier:true);

    internal static CandidateTrust? Load(string directory, UpdateServiceConfiguration service, Action<string> checkDirectory,
        Action<string> checkFile, Func<string, byte[]> loadIssuer,
        Func<X509Certificate2, byte[], string, string, string, CancellationToken, Task> verify,bool useSystemVerifier=false)
    {
        if (service.DeploymentScope is null) return null;
        if (service.DeploymentScope != "PREPRODUCTION_CANDIDATE") throw new InvalidDataException("Portée candidate invalide");
        string root = Path.GetFullPath(directory); checkDirectory(root);
        string path = Path.Combine(root, "candidate-trust.json"); checkFile(path);
        byte[] bytes;
        using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) {
            if (input.Length is <= 0 or > 8192) throw new InvalidDataException("Configuration de confiance invalide");
            using var output = new MemoryStream(); input.CopyTo(output); bytes = output.ToArray();
        }
        using var document = JsonDocument.Parse(bytes); UpdateMetadata.NoDuplicates(document.RootElement);
        var config = document.Deserialize<CandidateTrustConfig>(Json) ?? throw new InvalidDataException("Confiance absente");
        if (config.Schema != "kermaria-candidate-trust-v1" || config.Scope != "PREPRODUCTION_CANDIDATE" ||
            config.IssuerSha256 is not { Length: 64 } || !config.IssuerSha256.All(Uri.IsHexDigit) ||
            !Uri.TryCreate(config.CrlUrl, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttp ||
            url.UserInfo.Length != 0 || url.Fragment.Length != 0 || !Path.IsPathFullyQualified(config.CheckpointDirectory ?? ""))
            throw new InvalidDataException("Configuration de confiance candidate invalide");
        checkDirectory(config.CheckpointDirectory!);
        var issuer = loadIssuer(config.IssuerSha256);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(issuer), Convert.FromHexString(config.IssuerSha256)))
            throw new InvalidDataException("Émetteur différent de l'empreinte configurée");
        if(useSystemVerifier)verify=(leaf,der,pin,url,state,ct)=>Kermaria.Crl.FreshCrlVerifier.VerifyLeafAsync(leaf,der,pin,url,state,TimeSpan.FromSeconds(10),ct,config.SourceDistributionPoint);
        return new(root, config, SHA256.HashData(bytes), issuer, checkDirectory, checkFile, verify);
    }

    private static byte[] LoadIssuer(string pin)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try {
            var matches = certificates.Cast<X509Certificate2>().Where(c =>
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(c.RawData), Convert.FromHexString(pin))).ToArray();
            if (matches.Length == 0 || matches.Any(c=>!c.RawData.AsSpan().SequenceEqual(matches[0].RawData)) || !matches[0].Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority))
                throw new InvalidDataException("CA candidate absente ou ambiguë");
            return matches[0].RawData;
        } finally { foreach (var cert in certificates.Cast<X509Certificate2>()) cert.Dispose(); }
    }

    internal async Task VerifyAsync(X509Certificate2 certificate, CancellationToken token)
    {
        CheckContext();
        if (File.Exists(statePath)) checkFile(statePath);
        if (File.Exists(statePath + ".lock")) checkFile(statePath + ".lock");
        await verify(certificate, issuerDer, pin, crlUrl, statePath, token).ConfigureAwait(false);
        CheckContext(); checkFile(statePath); checkFile(statePath + ".lock");
    }

    internal bool VerifyServer(X509Certificate2? certificate, SslPolicyErrors errors)
    {
        if (certificate is null || errors != SslPolicyErrors.None) return false;
        try { VerifyAsync(certificate, CancellationToken.None).GetAwaiter().GetResult(); return true; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException or HttpRequestException or OperationCanceledException or System.Security.SecurityException or ArgumentException or FormatException or JsonException or PlatformNotSupportedException) { return false; }
    }

    private void CheckContext()
    {
        checkDirectory(directory); checkFile(configPath); checkDirectory(checkpointDirectory);
        using var input = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8192 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), configHash))
            throw new InvalidDataException("Configuration de confiance modifiée");
    }
}
