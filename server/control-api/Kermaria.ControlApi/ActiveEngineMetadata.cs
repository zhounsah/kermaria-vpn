using System.Text.Json;
public sealed partial class EngineStatusClient
{
    private async Task<EngineSnapshot> DecorateActive(EngineSnapshot snapshot,CancellationToken cancellation)
    {
        var empty=snapshot with{ConnectedClients=null,Sessions=snapshot.Sessions.Select(s=>s with{ClientId=null,Role=null}).ToArray()};
        if(settings.NetworkAccessRoot is null)return empty;
        try {
            UpdateStorageProtection.CheckDirectory(settings.NetworkAccessRoot);
            string path=Path.Combine(settings.NetworkAccessRoot,"bindings.json");UpdateStorageProtection.CheckFile(path);
            byte[] bytes=File.ReadAllBytes(path);if(bytes.Length>1048576)return empty;
            using var document=JsonDocument.Parse(bytes);UpdateStore.NoDuplicates(document.RootElement);
            var bindings=document.Deserialize<NetworkBindings>(new JsonSerializerOptions(JsonSerializerDefaults.Web){UnmappedMemberHandling=System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true})??throw new InvalidDataException();
            if(bindings.Schema!="kermaria-network-bindings-v1"||bindings.Organization!=snapshot.Organization||bindings.Peers is null||bindings.Peers.Length>256||bindings.Peers.Select(p=>p.ClientId).Distinct().Count()!=bindings.Peers.Length)return empty;
            var effective=await ReadEffectiveSessions(snapshot.Organization,cancellation);if(effective is null)return empty;
            return IdentifyActive(empty,effective,bindings);
        }catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or System.Security.SecurityException or ArgumentException){return empty;}
    }
    internal static EngineSnapshot IdentifyActive(EngineSnapshot snapshot,EffectiveSessions effective,NetworkBindings bindings)
    {
        if(snapshot.Organization!=effective.Organization||snapshot.Organization!=bindings.Organization)return snapshot;
        bool complete=true;
        var sessions=snapshot.Sessions.Select(s=>{
            var proof=effective.Sessions.SingleOrDefault(e=>e.HubId==s.HubId&&e.PortId==s.PortId);
            if(proof is null){complete=false;return s;}
            var client=bindings.Peers.Where(p=>p.Hub==s.HubId&&p.ClientPort==s.PortId&&p.ClientCertificateSha256.Equals(proof.CertificateThumbprint,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(client.Length==1)return s with{ClientId=client[0].ClientId,Role="client"};
            var gateways=bindings.Peers.Where(p=>p.Hub==s.HubId&&p.GatewayPort==s.PortId&&p.GatewayCertificateSha256.Equals(proof.CertificateThumbprint,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(gateways.Length>0)return s with{Role="gateway",ClientId=null};
            complete=false;return s;
        }).ToArray();
        return snapshot with{Sessions=sessions,ConnectedClients=complete?sessions.Count(s=>s.Role=="client"):null};
    }
}
