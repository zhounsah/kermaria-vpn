using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed class BetaNetworkClient : IDisposable
{
    private readonly L3ActiveProfile profile;
    private readonly HttpClient http;
    private readonly Uri endpoint;
    private readonly string clientId,key,statePath,quarantinePath;
    private readonly string[]? managedPrefixes;
    private readonly bool internetEgress;
    private readonly IPAddress[] controlEndpoints;
    private System.Security.Principal.WindowsIdentity? windowsIdentity;
    private readonly object gate=new();
    private NetworkGrant grant=null!;
    private ClientPacketCodec codec=null!;
    private BetaNetworkRoutes? routes;
    private DateTimeOffset nextRefresh;
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true,MaxDepth=8};
    private sealed record State(long Revision,long Sequence,string Hash);
    private BetaNetworkClient(L3ActiveProfile profile,HttpClient http,Uri endpoint,string clientId,string key,string[]? managedPrefixes, bool internetEgress, IPAddress[] controlEndpoints)
    {
        this.profile=profile;this.http=http;this.endpoint=endpoint;this.clientId=clientId;this.key=key;this.managedPrefixes=managedPrefixes;this.internetEgress=internetEgress;this.controlEndpoints=controlEndpoints;
        statePath=Path.Combine(L3ActiveProfiles.DirectoryPath,"network-"+profile.Id+".json");
        quarantinePath=Path.Combine(L3ActiveProfiles.DirectoryPath,"network-"+profile.Id+".quarantine");
        if(File.Exists(quarantinePath))throw new InvalidDataException("Routage en quarantaine ; contrôle manuel requis");
    }
    internal static async Task<BetaNetworkClient> OpenAsync(L3ActiveProfile profile,X509Certificate2 certificate,X509Certificate2 root,CandidateVpnRevocation? revocation,CancellationToken stop,System.Security.Principal.WindowsIdentity? windowsIdentity=null,string[]? managedPrefixes=null, bool internetEgress=false)
    {
        if(!CandidateVpnRevocation.ValidScope(profile.DeploymentScope)||revocation is null)throw new InvalidDataException("Confiance de bêta requise");
        string file=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"KermariaVPN","ActiveUpdate","update-config.json");
        CheckFile(file); using var document=JsonDocument.Parse(File.ReadAllBytes(file));PilotProfilesLab.ValidateUnique(document.RootElement);
        string Value(string name)=>document.RootElement.GetProperty(name).GetString()??throw new InvalidDataException("Paramètre absent");
        if(Value("deploymentScope")!=profile.DeploymentScope||!Value("clientCertificateSha256").Equals(profile.ClientSha256,StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Identité updater et VPN divergente");
        var origin=new Uri(Value("origin")); var endpoint=new Uri(profile.NetworkAccessEndpoint!);
        if(endpoint.Scheme!="https"||endpoint.UserInfo.Length!=0||endpoint.Fragment.Length!=0||endpoint.IdnHost!=origin.IdnHost||endpoint.Port!=origin.Port||endpoint.AbsolutePath!="/machine/v1/network-access/grant")
            throw new InvalidDataException("Origine des droits non autorisée");
        string clientId=Value("clientId");
        if(endpoint.Query!="?clientId="+Uri.EscapeDataString(clientId)+"&gateway=0")throw new InvalidDataException("Endpoint lié à un autre client");
        bool windows=profile.WindowsAuthenticationEndpoint is not null;
        if(windows) {
            if(windowsIdentity?.IsAuthenticated!=true || windowsIdentity.IsSystem)throw new AuthenticationException("Session utilisateur Windows requise");
            endpoint=new Uri(profile.WindowsAuthenticationEndpoint!);
            if(endpoint.Scheme!="https"||!endpoint.IdnHost.Equals(profile.ServerName,StringComparison.OrdinalIgnoreCase)||endpoint.UserInfo.Length!=0||endpoint.Fragment.Length!=0||endpoint.AbsolutePath!="/api/v1/client/windows-network-grant"||endpoint.Query!="?clientId="+Uri.EscapeDataString(clientId))throw new InvalidDataException("Origine Kerberos invalide");
        }
        IPAddress[] controlEndpoints = internetEgress
            ? [.. new[] { endpoint, revocation.FetchEndpoint }.Select(RequireIpv4Endpoint).Distinct()] : [];
        var handler=new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,CheckCertificateRevocationList=true,ClientCertificateOptions=ClientCertificateOption.Manual};
        if(windows)handler.UseDefaultCredentials=true;else handler.ClientCertificates.Add(certificate);
        handler.ServerCertificateCustomValidationCallback=(_,server,_,errors)=>{
            if(errors!=SslPolicyErrors.None||server is null)return false;
            QuicTransportActive.ValidateCertificate(server,root,"1.3.6.1.5.5.7.3.1");
            if(!windows)revocation.CheckAsync(certificate,server,root,CancellationToken.None).GetAwaiter().GetResult();return true;
        };
        var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(15)};
        var result=new BetaNetworkClient(profile,http,endpoint,clientId,Value("metadataPublicKey"),managedPrefixes,internetEgress,controlEndpoints);
        result.windowsIdentity=windowsIdentity;
        if(windows)http.DefaultRequestHeaders.Add("X-KVPN-Client","1");
        try {await result.RefreshIfDue(stop);return result;}catch{http.Dispose();throw;}
    }
    internal async Task RefreshIfDue(CancellationToken stop)
    {
        if(DateTimeOffset.UtcNow<nextRefresh)return;
        byte[] bytes;
        async Task<byte[]> Fetch() {
            using var response=await http.GetAsync(endpoint,stop);response.EnsureSuccessStatusCode();
            if(windowsIdentity is not null && (!response.Headers.TryGetValues("X-KVPN-Authentication",out var methods)||methods.SingleOrDefault()!="Kerberos"))throw new AuthenticationException("Kerberos non confirmé par le serveur");
            return await response.Content.ReadAsByteArrayAsync(stop);
        }
        if(windowsIdentity is not null)bytes=await System.Security.Principal.WindowsIdentity.RunImpersonatedAsync(windowsIdentity.AccessToken,Fetch);
        else bytes=await Fetch();
        if(bytes.Length>131072)throw new InvalidDataException("Droits réseau trop volumineux");
        using var document=JsonDocument.Parse(bytes);PilotProfilesLab.ValidateUnique(document.RootElement);
        var envelope=document.Deserialize<SignedNetworkGrant>(Json)??throw new InvalidDataException("Droits absents");
        var next=NetworkGrantVerifier.Verify(envelope,key,clientId,profile.ClientSha256,DateTimeOffset.UtcNow);
        if(next.Organization!=profile.Organization||next.Hub!=profile.Hub||next.ClientPort!=profile.Port||next.Vlan!=profile.Vlan||
            next.ClientIp!=profile.LocalIp||next.GatewayIp!=profile.PeerIp||!next.ClientMac.Equals(profile.LocalMac,StringComparison.OrdinalIgnoreCase)||!next.GatewayMac.Equals(profile.PeerMac,StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("Droits non liés au profil/admission");
        next = NetworkGrantVerifier.SelectInternetEgress(next, internetEgress);
        if (managedPrefixes is not null)
            next = NetworkGrantVerifier.RestrictVerifiedPrefixes(next, managedPrefixes);
        _=NetworkGrantVerifier.ValidateDnsServers(next,profile.DnsServers);
        string digest=Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(envelope.Payload)));
        lock(gate) {
            if(File.Exists(statePath)) {
                CheckFile(statePath);var prior=JsonSerializer.Deserialize<State>(File.ReadAllBytes(statePath),Json)??throw new InvalidDataException("État réseau absent");
                if(next.ConfigurationRevision<prior.Revision||next.GrantSequence<prior.Sequence||next.GrantSequence==prior.Sequence&&prior.Hash!=digest)
                    throw new InvalidDataException("Rejeu des droits réseau");
            }
            string temporary=statePath+"."+Guid.NewGuid().ToString("N")+".tmp";
            using(var output=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)) {
                JsonSerializer.Serialize(output,new State(next.ConfigurationRevision,next.GrantSequence,digest),Json);output.Flush(true);
            }
            CheckFile(temporary);
            if(File.Exists(statePath))File.Replace(temporary,statePath,null);else File.Move(temporary,statePath);
            routes?.Apply(next);grant=next;codec=new ClientPacketCodec(next);nextRefresh=DateTimeOffset.UtcNow.AddSeconds(30);
        }
    }
    internal IDisposable ApplyRoutes(uint index,IPAddress transport)
    {
        lock(gate) {
            routes=new BetaNetworkRoutes(index,IPAddress.Parse(grant.GatewayIp),transport, additionalEndpoints: controlEndpoints);
            try{routes.Apply(grant);return new RouteLease(this);}catch{Quarantine();try{routes.Dispose();}catch{};throw;}
        }
    }
    internal void Check(){lock(gate){NetworkGrantVerifier.CheckLifetime(grant,DateTimeOffset.UtcNow);routes?.Check();}}
    internal IPAddress[] DnsServers(){lock(gate){Check();return NetworkGrantVerifier.ValidateDnsServers(grant,profile.DnsServers);}}
    internal NetworkGrant SessionGrant(){lock(gate){Check();return grant with {AllowedPrefixes=[..grant.AllowedPrefixes]};}}
    internal byte[] Encode(byte[] packet){lock(gate){Check();return codec.EncodeOutgoing(packet);}}
    internal byte[] Decode(byte[] frame){lock(gate){Check();return codec.DecodeIncoming(frame);}}
    private void ReleaseRoutes(){lock(gate){try{routes?.Dispose();routes=null;}catch{Quarantine();throw;}}}
    private void Quarantine(){if(!File.Exists(quarantinePath)){using var f=new FileStream(quarantinePath,FileMode.CreateNew,FileAccess.Write,FileShare.Read,4096,FileOptions.WriteThrough);f.Write("network_cleanup_uncertain"u8);f.Flush(true);}}
    public void Dispose(){ReleaseRoutes();http.Dispose();}
    private sealed class RouteLease(BetaNetworkClient owner):IDisposable{public void Dispose()=>owner.ReleaseRoutes();}
    private static IPAddress RequireIpv4Endpoint(Uri endpoint) =>
        IPAddress.TryParse(endpoint.Host, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? address : throw new InvalidDataException("Le mode Internet exige une adresse IPv4 fixe pour les points de contrôle.");

    private static void CheckFile(string path){var f=new FileInfo(path);PilotProfilesLab.CheckDirectory(f.Directory!);PilotProfilesLab.CheckAcl(f.GetAccessControl());L3ServiceLab.RequireDacl(f.GetAccessControl());if((f.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Fichier redirigé");}
}
