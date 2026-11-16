using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;
internal static class InstalledPolicy
{
    internal static string Hash(L3ActiveProfile profile)=>Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(profile)));
    internal static PolicyDecision Validate(string id)
    {
        var now=DateTimeOffset.UtcNow;
        try {
            if(!L3ActiveProfiles.ValidId(id)||L3ActiveMaintenance.IsBlocked())return new(false,null,"maintenance_or_invalid_profile",now);
            var p=L3ActiveProfiles.Load().SingleOrDefault(p=>p.Id==id);
            if(p is null)return new(false,null,"unconfigured",now);
            if(!VpnProtocols.ImplementedInActiveClient(p.Protocol))return new(false,null,"unsupported_protocol",now);
            if(p.LabAuthorization is not null) _=SignedLabL3Authorization.Validate(p);
            using var issuer=LabServiceCertificates.Find(StoreName.Root,Convert.FromHexString(p.RootSha256),false);
            if (p.Authentication is not (null or "Certificate" or "DirectoryPassword")) return new(false,null,"unsupported_authentication",now);
            if (p.Authentication != "DirectoryPassword" || !string.IsNullOrEmpty(p.ClientSha256))
            {
                using var client=LabServiceCertificates.Find(StoreName.My,Convert.FromHexString(p.ClientSha256),false);
                QuicTransportActive.ValidateCertificate(client,issuer,"1.3.6.1.5.5.7.3.2");
            }
            var fresh = CandidateVpnRevocation.Load(p);
            WssDataTransport.RequireFresh(WssDataTransport.ProfileEndpoint(p), fresh);
            return new(true,Hash(p),"validated_installed_identity",now);
        }catch(Exception e)when(e is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException or System.Security.Authentication.AuthenticationException or ArgumentException or InvalidOperationException or JsonException or System.Management.ManagementException or System.Security.SecurityException or FormatException or KeyNotFoundException) {return new(false,null,"unavailable_or_invalid_identity",now);}
    }
    internal static async Task Require(L3ActiveProfile profile,CancellationToken stop)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(stop);timeout.CancelAfter(TimeSpan.FromSeconds(6));
        var reply=await LocalServicePipe.Call(ServiceNames.Policy,ServiceNames.PolicyPipe,"ValidateProfile",profile.Id,timeout.Token);
        RequireDecision(profile,reply.Policy,DateTimeOffset.UtcNow);
    }
    internal static void RequireDecision(L3ActiveProfile profile,PolicyDecision? decision,DateTimeOffset now)
    {
        if(decision is not {Allowed:true,ProfileHash:not null}||decision.ProfileHash!=Hash(profile)||now-decision.CheckedAt>TimeSpan.FromSeconds(10)||decision.CheckedAt>now.AddSeconds(2))throw new UnauthorizedAccessException("Politique du poste non validée");
    }
}
