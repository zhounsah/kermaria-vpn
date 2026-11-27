using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Crl;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal sealed record ClientCertificateRevocation(string IssuerSha256, string CrlUrl, string CheckpointDirectory);
internal sealed record CandidateVpnTrust(string Schema,string Scope,string IssuerSha256,string CrlUrl,string CheckpointDirectory,string? SourceDistributionPoint=null,
    [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ClientCertificateRevocation? ClientRevocation=null);
internal sealed class CandidateVpnRevocation(CandidateVpnTrust settings, ProfileClientAuthority? clientAuthority = null)
{
    private readonly SemaphoreSlim gate=new(1,1);
    private readonly ProfileClientAuthority? splitAuthority = clientAuthority;
    // Scoped to this verifier and the worker's execution context, never shared
    // between sessions. Transports still call CheckAsync with None.
    private readonly AsyncLocal<CancellationToken?> sessionToken = new();
    internal async Task RunSessionCheckAsync(Action check, CancellationToken stop, TimeSpan? timeout = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(timeout ?? TimeSpan.FromSeconds(10));
        try
        {
            await Task.Run(() => {
                sessionToken.Value = deadline.Token;
                try { deadline.Token.ThrowIfCancellationRequested(); check(); deadline.Token.ThrowIfCancellationRequested(); }
                finally { sessionToken.Value = null; }
            }).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("Délai de revalidation de session dépassé", e); }
    }
    internal Uri FetchEndpoint => new(settings.CrlUrl, UriKind.Absolute);
    internal static CandidateVpnRevocation? Load(L3ActiveProfile profile) => LoadFrom(profile, L3ActiveProfiles.DirectoryPath);
    internal static CandidateVpnRevocation? LoadFrom(L3ActiveProfile profile, string profileDirectory)
    {
        if (profile.DeploymentScope is null)
        {
            if (profile.LabAuthorization is null) throw new InvalidDataException("Périmètre de confiance requis");
            // A filename is not an authorization: validate the signed, profile-bound
            // LAB grant before allowing the legacy path without a fresh CRL verifier.
            SignedLabL3Authorization.Validate(profile).CheckTime(DateTimeOffset.UtcNow);
            return null;
        }
        if (!ValidScope(profile.DeploymentScope)) throw new InvalidDataException("Périmètre du profil invalide");
        string scopedDirectory=WindowsCommercialProfileImportStore.TrustDirectory(profileDirectory,profile.Id);
        // A scoped directory is an explicit trust boundary. Missing or invalid
        // scoped data must not fall back to a different global trust/journal.
        string path=Path.Exists(scopedDirectory)
            ? WindowsCommercialProfileImportStore.TrustPath(profileDirectory,profile.Id)
            : Path.Combine(profileDirectory,"candidate-trust.json");
        var info=new FileInfo(path);PilotProfilesLab.CheckDirectory(info.Directory!);PilotProfilesLab.CheckAcl(info.GetAccessControl());L3ServiceLab.RequireDacl(info.GetAccessControl());
        using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(input.Length is <= 0 or > 8192)throw new InvalidDataException("Confiance candidate invalide");
        using var json=JsonDocument.Parse(input);PilotProfilesLab.ValidateUnique(json.RootElement);
        var config=json.Deserialize<CandidateVpnTrust>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true})??throw new InvalidDataException("Confiance absente");
        ValidateTrust(profile, config);
        var directory=new DirectoryInfo(config.CheckpointDirectory);PilotProfilesLab.CheckDirectory(directory);L3ServiceLab.RequireDacl(directory.GetAccessControl());
        if (config.ClientRevocation is { } client)
        {
            var clientDirectory = new DirectoryInfo(client.CheckpointDirectory);
            PilotProfilesLab.CheckDirectory(clientDirectory);
            L3ServiceLab.RequireDacl(clientDirectory.GetAccessControl());
        }
        using var clientIssuer = ProfileTrustRoot.LoadClientIssuer(profile);
        return new(config, profile.ClientCertificateAuthority);
    }
    // LAB_ONLY is reserved for signed lab authorization, never a commercial scope.
    internal static bool ValidScope(string? scope) => L3ActiveProfiles.ValidId(scope) && scope != "LAB_ONLY";
    internal static void ValidateTrust(L3ActiveProfile profile, CandidateVpnTrust config)
    {
        if (!ValidScope(profile.DeploymentScope) || config.Schema != "kermaria-candidate-trust-v1" ||
            config.Scope != profile.DeploymentScope || config.IssuerSha256 is not { Length: 64 } ||
            !config.IssuerSha256.All(Uri.IsHexDigit) ||
            !string.Equals(config.IssuerSha256, profile.RootSha256, StringComparison.OrdinalIgnoreCase) ||
            !Uri.TryCreate(config.CrlUrl, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttp ||
            url.UserInfo.Length != 0 || url.Fragment.Length != 0 || string.IsNullOrWhiteSpace(config.CheckpointDirectory))
            throw new InvalidDataException("Confiance non liée au profil");
        if (profile.ClientCertificateAuthority is { } expected)
        {
            if (config.ClientRevocation is not { } client ||
                !string.Equals(client.IssuerSha256, expected.IssuerSha256, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(client.IssuerSha256, config.IssuerSha256, StringComparison.OrdinalIgnoreCase) ||
                client.CrlUrl != expected.RevocationListUrl || !CommercialProfileImportInput.ValidCrlUrl(client.CrlUrl) ||
                !Path.IsPathFullyQualified(client.CheckpointDirectory) || client.CheckpointDirectory.StartsWith('\\') ||
                string.Equals(Path.GetFullPath(client.CheckpointDirectory).TrimEnd(Path.DirectorySeparatorChar),
                    Path.GetFullPath(config.CheckpointDirectory).TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Confiance et journal CRL du certificat client non liés au profil");
        }
        else if (config.ClientRevocation is not null)
            throw new InvalidDataException("Autorité de révocation cliente inattendue");
    }

    internal static void ValidateClientCertificate(X509Certificate2 certificate, X509Certificate2 serverIssuer, CandidateVpnRevocation? fresh)
    {
        using var clientIssuer = fresh?.splitAuthority is { } client ? ProfileTrustRoot.LoadClientIssuer(client) : null;
        QuicTransportActive.ValidateCertificate(certificate, clientIssuer ?? serverIssuer, "1.3.6.1.5.5.7.3.2");
    }
    internal async Task CheckAsync(X509Certificate2? client,X509Certificate2 server,X509Certificate2 issuer,CancellationToken token)
    {
        using var session = sessionToken.Value is { } current ? CancellationTokenSource.CreateLinkedTokenSource(token, current) : null;
        if (session is not null) token = session.Token;
        if(!string.Equals(issuer.GetCertHashString(HashAlgorithmName.SHA256),settings.IssuerSha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Émetteur candidat différent");
        await gate.WaitAsync(token).ConfigureAwait(false);
        try {
            string checkpoint=Path.Combine(settings.CheckpointDirectory,"vpn-crl.v1.json");
            if (settings.ClientRevocation is { } clientRevocation)
            {
                if (client is null || splitAuthority is null) throw new InvalidDataException("Certificat ou autorité du client indisponible");
                using var clientIssuer = ProfileTrustRoot.LoadClientIssuer(splitAuthority);
                await FreshCrlVerifier.VerifyLeafAsync(client, clientIssuer.RawData, clientRevocation.IssuerSha256,
                    clientRevocation.CrlUrl, Path.Combine(clientRevocation.CheckpointDirectory, "vpn-crl.v1.json"),
                    TimeSpan.FromSeconds(3), token).ConfigureAwait(false);
            }
            else if (client is not null)
                await FreshCrlVerifier.VerifyLeafAsync(client,issuer.RawData,settings.IssuerSha256,settings.CrlUrl,checkpoint,TimeSpan.FromSeconds(3),token,settings.SourceDistributionPoint).ConfigureAwait(false);
            await FreshCrlVerifier.VerifyLeafAsync(server,issuer.RawData,settings.IssuerSha256,settings.CrlUrl,checkpoint,TimeSpan.FromSeconds(3),token,settings.SourceDistributionPoint).ConfigureAwait(false);
        }finally{gate.Release();}
    }
}
