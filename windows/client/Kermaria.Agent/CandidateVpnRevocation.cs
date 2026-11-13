using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Crl;

namespace Kermaria.Agent;

internal sealed record CandidateVpnTrust(string Schema,string Scope,string IssuerSha256,string CrlUrl,string CheckpointDirectory,string? SourceDistributionPoint=null);
internal sealed class CandidateVpnRevocation(CandidateVpnTrust settings)
{
    private readonly SemaphoreSlim gate=new(1,1);
    internal Uri FetchEndpoint => new(settings.CrlUrl, UriKind.Absolute);
    internal static CandidateVpnRevocation? Load(L3ActiveProfile profile)
    {
        if(profile.DeploymentScope is null) return null;
        if(profile.DeploymentScope != "PREPRODUCTION_CANDIDATE") throw new InvalidDataException("Périmètre du profil inconnu");
        string path=Path.Combine(L3ActiveProfiles.DirectoryPath,"candidate-trust.json");
        var info=new FileInfo(path);PilotProfilesLab.CheckDirectory(info.Directory!);PilotProfilesLab.CheckAcl(info.GetAccessControl());L3ServiceLab.RequireDacl(info.GetAccessControl());
        using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(input.Length is <= 0 or > 8192)throw new InvalidDataException("Confiance candidate invalide");
        using var json=JsonDocument.Parse(input);PilotProfilesLab.ValidateUnique(json.RootElement);
        var config=json.Deserialize<CandidateVpnTrust>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true})??throw new InvalidDataException("Confiance absente");
        if(config.Schema!="kermaria-candidate-trust-v1" || config.Scope!=profile.DeploymentScope ||
            !string.Equals(config.IssuerSha256,profile.RootSha256,StringComparison.OrdinalIgnoreCase) ||
            !Uri.TryCreate(config.CrlUrl,UriKind.Absolute,out var url) || url.Scheme!=Uri.UriSchemeHttp || url.UserInfo.Length!=0 || url.Fragment.Length!=0)
            throw new InvalidDataException("Confiance non liée au profil");
        var directory=new DirectoryInfo(config.CheckpointDirectory);PilotProfilesLab.CheckDirectory(directory);L3ServiceLab.RequireDacl(directory.GetAccessControl());
        return new(config);
    }
    internal async Task CheckAsync(X509Certificate2 client,X509Certificate2 server,X509Certificate2 issuer,CancellationToken token)
    {
        if(!string.Equals(issuer.GetCertHashString(HashAlgorithmName.SHA256),settings.IssuerSha256,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Émetteur candidat différent");
        await gate.WaitAsync(token).ConfigureAwait(false);
        try {
            string checkpoint=Path.Combine(settings.CheckpointDirectory,"vpn-crl.v1.json");
            await FreshCrlVerifier.VerifyLeafAsync(client,issuer.RawData,settings.IssuerSha256,settings.CrlUrl,checkpoint,TimeSpan.FromSeconds(3),token,settings.SourceDistributionPoint).ConfigureAwait(false);
            await FreshCrlVerifier.VerifyLeafAsync(server,issuer.RawData,settings.IssuerSha256,settings.CrlUrl,checkpoint,TimeSpan.FromSeconds(3),token,settings.SourceDistributionPoint).ConfigureAwait(false);
        }finally{gate.Release();}
    }
}
