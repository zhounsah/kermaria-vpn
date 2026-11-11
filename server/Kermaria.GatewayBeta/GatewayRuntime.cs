using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Agent;
using Kermaria.Crl;
using Kermaria.NetworkAccess;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kermaria.GatewayBeta;

public sealed record GatewayPeer(string ClientId,string ClientCertificateSha256,string GatewayCertificateSha256,string GrantEndpoint,bool AllowInternetEgress=false);
public sealed record GatewayConfiguration(string Schema,string Organization,Guid MachineUuid,string TransportAddress,
    ushort TransportPort,string ServerName,string RootSha256,string CrlUrl,string MetadataPublicKey,string PoolPrefix,
    string NatName,string WintunPath,GatewayPeer[] Peers,string? SourceDistributionPoint=null);

internal sealed class GatewayRuntime(ILogger<GatewayRuntime> log) : BackgroundService
{
    internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"KermariaVPN","GatewayBeta");
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true,MaxDepth=8};
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var directory=new DirectoryInfo(Root); PilotProfilesLab.CheckDirectory(directory); L3ServiceLab.RequireDacl(directory.GetAccessControl());
        string file=Path.Combine(Root,"service.json"); CheckFile(file);
        var cfg=JsonSerializer.Deserialize<GatewayConfiguration>(File.ReadAllBytes(file),Json)??throw new InvalidDataException("Configuration gateway absente");
        using var system=new System.Management.ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var systems=system.Get();
        var ids=systems.Cast<System.Management.ManagementObject>().Select(o=>Guid.Parse((string)o["UUID"])).ToArray();
        if(cfg.Schema!="kermaria-gateway-beta-v1"||ids.Length!=1||ids[0]!=cfg.MachineUuid||cfg.TransportPort==0||
            cfg.Peers is null||cfg.Peers.Length is <1 or >16||cfg.Peers.Select(p=>p.ClientId).Distinct().Count()!=cfg.Peers.Length)
            throw new InvalidDataException("Configuration gateway non liée à cette machine");
        _=NetworkGrantVerifier.Prefix(cfg.PoolPrefix);
        using var stop=CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var tasks=cfg.Peers.Select(p=>RunPeer(cfg,p,stop.Token)).ToArray();
        try { await await Task.WhenAny(tasks); }
        finally { stop.Cancel(); try{await Task.WhenAll(tasks);}catch{} }
        if(!stoppingToken.IsCancellationRequested) throw new IOException("Une session gateway s'est arrêtée");
    }

    private sealed record GrantSnapshot(NetworkGrant Grant, GatewayPacketCodec Codec, byte[] GatewayMac)
    {
        internal static GrantSnapshot Create(NetworkGrant grant) => new(grant, new GatewayPacketCodec(grant), NetworkGrantVerifier.Mac(grant.GatewayMac));
    }

    private async Task RunPeer(GatewayConfiguration cfg,GatewayPeer peer,CancellationToken stop)
    {
        string trust=Path.Combine(Root,"trust"); RequireDirectory(trust);
        using var root=LabServiceCertificates.Find(StoreName.Root,Convert.FromHexString(cfg.RootSha256),false);
        using var certificate=LabServiceCertificates.Find(StoreName.My,Convert.FromHexString(peer.GatewayCertificateSha256),true);
        if(!certificate.HasPrivateKey)throw new AuthenticationException("Clé de passerelle absente");
        var remote=new Uri(peer.GrantEndpoint);
        if(remote.Scheme!="https"||remote.UserInfo.Length!=0||
            (remote.Host!=cfg.ServerName && (!IPAddress.TryParse(remote.Host,out var endpointIp)||!endpointIp.Equals(IPAddress.Parse(cfg.TransportAddress))))||remote.Fragment.Length!=0)
            throw new InvalidDataException("Origine de droits non autorisée");
        using var handler=new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,CheckCertificateRevocationList=true,ClientCertificateOptions=ClientCertificateOption.Manual};
        handler.ClientCertificates.Add(certificate);
        handler.ServerCertificateCustomValidationCallback=(_,server,_,errors)=>{
            if(errors!=SslPolicyErrors.None||server is null)return false;
            FreshCrlVerifier.VerifyLeafAsync(server,root.RawData,cfg.RootSha256,cfg.CrlUrl,Path.Combine(trust,"gateway-http-crl.json"),TimeSpan.FromSeconds(5),SourceDistributionPoint: cfg.SourceDistributionPoint).GetAwaiter().GetResult();
            return true;
        };
        using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(15)};
        async Task<NetworkGrant> Fetch()
        {
            var bytes=await http.GetByteArrayAsync(remote,stop);
            if(bytes.Length>131072)throw new InvalidDataException("Droits trop volumineux");
            using var document=JsonDocument.Parse(bytes); PilotProfilesLab.ValidateUnique(document.RootElement);
            var envelope=document.Deserialize<SignedNetworkGrant>(Json)??throw new InvalidDataException("Droits absents");
            var result=NetworkGrantVerifier.Verify(envelope,cfg.MetadataPublicKey,peer.ClientId,peer.ClientCertificateSha256,DateTimeOffset.UtcNow);
            if(result.Organization!=cfg.Organization||!result.GatewayCertificateSha256.Equals(peer.GatewayCertificateSha256,StringComparison.OrdinalIgnoreCase))
                throw new AuthenticationException("Droits d'une autre passerelle");

            var pool=NetworkGrantVerifier.Prefix(cfg.PoolPrefix);
            if(!pool.Contains(IPAddress.Parse(result.ClientIp))||!pool.Contains(IPAddress.Parse(result.GatewayIp))||
                result.AllowedPrefixes.Select(NetworkGrantVerifier.Prefix).Any(p=>p.Contains(pool.BaseAddress)||pool.Contains(p.BaseAddress)))
                throw new InvalidDataException("Pool et ressources en recouvrement");
            return NetworkGrantVerifier.SelectInternetEgress(result, result.AllowInternetEgress && peer.AllowInternetEgress);
        }
        GrantSnapshot current=GrantSnapshot.Create(await Fetch());
        await FreshCrlVerifier.VerifyLeafAsync(certificate,root.RawData,cfg.RootSha256,cfg.CrlUrl,Path.Combine(trust,"gateway-client-crl.json"),TimeSpan.FromSeconds(5),stop,cfg.SourceDistributionPoint);
        await using var connection=await QuicTransportActive.ConnectAsync(new(IPAddress.Parse(cfg.TransportAddress),0),new(IPAddress.Parse(cfg.TransportAddress),cfg.TransportPort),
            cfg.ServerName,root,certificate,cfg.Organization,current.Grant.Hub,stop,allowHostGateway:true);
        var admission=connection.Admission;
        void Check()
        {
            var snapshot=Volatile.Read(ref current);
            var g=snapshot.Grant;
            NetworkGrantVerifier.CheckLifetime(g,DateTimeOffset.UtcNow);
            if(!snapshot.GatewayMac.AsSpan().SequenceEqual(admission.Mac.Span)||admission.Port!=g.GatewayPort||admission.Vlan!=g.Vlan)
                throw new AuthenticationException("Admission gateway non liée au droit");
            _=admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
        }
        Check();
        using var device=WintunDevice.Load(cfg.WintunPath,WintunDevice.OfficialAmd64Sha256);
        var guid=L3ActiveAdapterIdentity.ForProfile(cfg.Organization,current.Grant.Hub,"gateway-"+peer.ClientId);
        device.Open("KermariaGateway-"+peer.ClientId,true,"KermariaGateway",guid);device.Start();
        uint index=device.GetInterfaceIndex();
        using var network=WindowsGatewayNetworkBackend.Prepare(index,guid,current.Grant.GatewayIp,current.Grant.ClientIp,cfg.PoolPrefix,cfg.NatName,Path.Combine(Root,"network-state"));
        using var linked=CancellationTokenSource.CreateLinkedTokenSource(stop);
        async Task Refresh()
        {
            while(true){await Task.Delay(TimeSpan.FromSeconds(30),linked.Token);var next=await Fetch();var prior=Volatile.Read(ref current).Grant;
                if(next.GrantSequence<prior.GrantSequence||next.ConfigurationRevision<prior.ConfigurationRevision||next.ClientIp!=prior.ClientIp||next.GatewayIp!=prior.GatewayIp||next.Hub!=prior.Hub||next.ClientPort!=prior.ClientPort||next.GatewayPort!=prior.GatewayPort||next.Vlan!=prior.Vlan||next.ClientMac!=prior.ClientMac||next.GatewayMac!=prior.GatewayMac)
                    throw new InvalidDataException("Changement d'identité ou rejeu de droits");
                Volatile.Write(ref current,GrantSnapshot.Create(next));connection.CheckRevocation();}
        }
        await using var wire=new Transport(connection);
        using var adapter=new Device(device);
        var refusals=new PacketRefusalLogLimiter(TimeProvider.System,TimeSpan.FromSeconds(30));
        var pump=GatewayPacketPump.RunAsync(wire,adapter,frame=>Volatile.Read(ref current).Codec.DecodeClient(frame),
            packet=>Volatile.Read(ref current).Codec.EncodeReturn(packet),Check,
            ready=>log.LogInformation("gateway_peer {Client} {Ready} {Revision}",peer.ClientId,ready,Volatile.Read(ref current).Grant.ConfigurationRevision),linked.Token,
            reason=>refusals.Record(reason,(category,suppressed)=>log.LogWarning("gateway_packet_refused {Client} {Revision} {Reason} {SuppressedCount}",peer.ClientId,Volatile.Read(ref current).Grant.ConfigurationRevision,category,suppressed)));
        var refresh=Refresh();
        try {await await Task.WhenAny(pump,refresh);}
        finally {linked.Cancel();try{await Task.WhenAll(pump,refresh);}catch{}}
    }
    private static void RequireDirectory(string path){var d=new DirectoryInfo(path);PilotProfilesLab.CheckDirectory(d);L3ServiceLab.RequireDacl(d.GetAccessControl());}
    private static void CheckFile(string path){var f=new FileInfo(path);PilotProfilesLab.CheckAcl(f.GetAccessControl());L3ServiceLab.RequireDacl(f.GetAccessControl());if((f.Attributes&FileAttributes.ReparsePoint)!=0)throw new InvalidDataException("Fichier redirigé");}
    private sealed class Device(WintunDevice device):IGatewayDevice{public ValueTask<byte[]> ReadAsync(CancellationToken token)=>device.ReadPacketAsync(token);public byte[]? TryRead()=>device.TryReadPacket();public bool Write(byte[] packet)=>device.TryWritePacket(packet);public void Dispose(){} }
    private sealed class Transport(QuicTransportActive transport):IGatewayTransport{public ValueTask<byte[]?> ReadAsync(CancellationToken token)=>transport.ReadAsync(token);public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames,CancellationToken token)=>transport.WriteBatchAsync(frames,token);public ValueTask DisposeAsync()=>ValueTask.CompletedTask;}
}

// Une instance par pair ; les catégories fermées bornent aussi la mémoire en cas de nouvelle raison.
internal sealed class PacketRefusalLogLimiter(TimeProvider clock, TimeSpan interval)
{
    private sealed class Bucket { internal bool Started; internal long Timestamp; internal long Suppressed; }
    private readonly object gate=new();
    private readonly Bucket incoming=new(), outgoing=new(), other=new();

    internal void Record(string reason, Action<string,long> emit)
    {
        string category=reason is "incoming_policy_denied" or "outgoing_policy_denied" ? reason : "other";
        lock(gate)
        {
            Bucket bucket=category=="incoming_policy_denied" ? incoming : category=="outgoing_policy_denied" ? outgoing : other;
            long now=clock.GetTimestamp();
            if(bucket.Started && clock.GetElapsedTime(bucket.Timestamp,now)<interval)
            {
                if(bucket.Suppressed<long.MaxValue) bucket.Suppressed++;
                return;
            }
            long suppressed=bucket.Suppressed;
            bucket.Started=true; bucket.Timestamp=now; bucket.Suppressed=0;
            emit(category,suppressed);
        }
    }
}
