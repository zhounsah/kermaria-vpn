using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;

namespace Kermaria.NativeLab;

// An explicit side-by-side lab entry point; never selected by an installed service.
// It reuses NativeClientSession with a private, separately signed profile store.
internal static class MultiprotocolProof
{
    private const string Root = @"C:\Program Files\KermariaMultiprotocolLab-20261113";
    private const string Hash = "B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3";
    private static string State => Path.Combine(Root,"state");
    private static string Library => Path.Combine(Root,"app","wireguard.dll");
    private static readonly Guid Client = Guid.Parse("ad8b4d49-9fc3-420a-885f-636d2980675c");
    private static readonly Guid Gateway = Guid.Parse("2d11909a-9584-46b7-9903-40ec3dc5bb72");
    private sealed record PublicKey(Guid Machine, string Key);
    private static void Emit(string stage, object? detail=null) => Console.WriteLine(JsonSerializer.Serialize(new {timestamp=DateTimeOffset.UtcNow,scope="LAB_ONLY",stage,detail}));
    private static void Save(string name,object value) => File.WriteAllText(Path.Combine(State,name),JsonSerializer.Serialize(value,NativeGrantVerifier.Json),new UTF8Encoding(false));

    internal static async Task<int> Run(string operation)
    {
        try
        {
            using var identity=WindowsIdentity.GetCurrent();
            Guid machine=NativeClientProfiles.MachineId();
            if(!identity.IsSystem || !string.Equals(AppContext.BaseDirectory.TrimEnd('\\'),Path.Combine(Root,"app"),StringComparison.OrdinalIgnoreCase) ||
                !(machine==Client && Environment.MachineName=="KVP-SPEED8-CLI" || machine==Gateway && Environment.MachineName=="KVP-WIN-GW"))
                throw new UnauthorizedAccessException("Cible du banc multiprotocole refusée");
            var auth=new LabDeadline(); auth.Check();
            if(operation=="keygen")
            {
                if(Directory.Exists(State))throw new InvalidDataException("État préexistant : aucun écrasement");
                Directory.CreateDirectory(State);
                using var pair=await WindowsWireGuardEngine.CreateKeyPairAsync(Library,Convert.FromHexString(Hash),auth,CancellationToken.None);
                byte[] encrypted=ProtectedData.Protect(pair.PrivateKey,Encoding.UTF8.GetBytes("KermariaNative:wireguard"),DataProtectionScope.LocalMachine);
                try{File.WriteAllBytes(Path.Combine(State,"native-wg.key"),encrypted);}finally{CryptographicOperations.ZeroMemory(encrypted);}
                Save("public.json",new PublicKey(machine,Convert.ToBase64String(pair.PublicKey)));
                Emit("keygen_complete",new {machine});return 0;
            }
            var peer=NativeClientProfiles.ReadJson<PublicKey>(Path.Combine(State,"peer.json"));
            if(peer.Machine!=(machine==Client?Gateway:Client)||Convert.FromBase64String(peer.Key).Length!=32)throw new InvalidDataException("Pair du banc inattendu");
            if(operation=="listen" && machine==Gateway)await Listen(peer,auth);
            else if(operation=="client" && machine==Client)await Connect(peer,machine);
            else throw new InvalidDataException("Opération de banc refusée");
            Emit("complete");return 0;
        }
        catch(Exception e){Emit("failed",new {type=e.GetType().Name,code=e.HResult});return 1;}
    }

    private static async Task Listen(PublicKey peer,LabDeadline auth)
    {
        byte[] encrypted=NativeClientProfiles.ReadProtected(Path.Combine(State,"native-wg.key"));
        byte[] secret=ProtectedData.Unprotect(encrypted,Encoding.UTF8.GetBytes("KermariaNative:wireguard"),DataProtectionScope.LocalMachine);
        CryptographicOperations.ZeroMemory(encrypted);
        INativeSession? session=null;
        try
        {
            session=await WindowsWireGuardListeningEngine.StartWithManagedNetworkAsync(new WireGuardManagedConfiguration
            {
                LibraryPath=Library,LibrarySha256=Convert.FromHexString(Hash),PrivateKey=secret,PeerPublicKey=Convert.FromBase64String(peer.Key),
                Endpoint=new IPEndPoint(IPAddress.Parse("198.18.90.2"),51820),LocalAddress=IPAddress.Parse("10.254.86.1"),LocalPrefixLength=32,
                AllowedIps=[new(IPAddress.Parse("10.254.86.2"),32)],PersistentKeepaliveSeconds=0
            },51820,auth,CancellationToken.None);
            CryptographicOperations.ZeroMemory(secret);
            Emit("listening");
            while(!File.Exists(Path.Combine(Root,"stop")))
            {
                auth.Check();var observation=await session.ObserveAsync(CancellationToken.None);
                int success=0;
                if(observation.Negotiated)
                {
                    var iface=ManagedNativeInterface.Capture(observation.InterfaceIndex,IPAddress.Parse("10.254.86.1"));
                    for(int i=0;i<3;i++)if(await ManagedNativeNetwork.ProbeAsync(iface,IPAddress.Parse("10.254.86.2"),CancellationToken.None))success++;
                }
                Emit("gateway_observation",new{observation,pingSuccess=success});
                await Task.Delay(1000);
            }
        }
        finally {CryptographicOperations.ZeroMemory(secret);if(session is not null)await session.DisposeAsync();Emit("gateway_closed");}
    }

    private static async Task Connect(PublicKey peer,Guid machine)
    {
        var profile=new NativeClientProfile("wireguard","LAB_ONLY multiprotocole","wireguard","org-lab","hub-lab","198.18.90.1",51820,
            "vpn-gw.lab.invalid","10.254.86.2","10.254.86.1",["10.254.86.1/32"],WireGuard:new(Library,Hash,Path.Combine(State,"native-wg.key"),peer.Key));
        using var signer=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Save("native-profiles.json",new NativeProfileDocument("kermaria-native-profiles-v1","LAB_ONLY",machine,[profile]));
        Save("native-trust.json",new NativeTrustDocument("kermaria-native-trust-v1","LAB_ONLY",machine,Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo())));
        var now=DateTimeOffset.UtcNow;
        var grant=new NativeGrant("kermaria-native-grant-v1","LAB_ONLY",machine,"S-1-5-18",profile.Id,profile.Protocol,profile.Organization,profile.Hub,
            NativeClientProfiles.Hash(profile),1,1,now.AddSeconds(-1),now.AddMinutes(8),profile.AllowedPrefixes);
        foreach(var wrong in new[]{grant with {SubjectSid="S-1-5-21-1-2-3-1001"},grant with {Organization="foreign"},grant with {Protocol="ikev2"}})
        {
            Save("native-grant-wireguard.json",NativeGrantVerifier.Sign(wrong,signer,DateTimeOffset.UtcNow));
            try{using var denied=new NativeClientLease(profile,"S-1-5-18",State);throw new InvalidOperationException("Droit négatif accepté");}
            catch(UnauthorizedAccessException){Emit("negative_denied",new{wrong.Protocol,wrong.Organization,wrong.SubjectSid});}
        }
        for(int cycle=1;cycle<=2;cycle++)
        {
            Save("native-grant-wireguard.json",NativeGrantVerifier.Sign(grant with {Sequence=cycle},signer,DateTimeOffset.UtcNow));
            var status=new ActiveSessionStatus(profile.Id,profile.Protocol,profile.Organization,profile.Hub,"S-1-5-18");
            var ready=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var stop=new CancellationTokenSource();
            var task=NativeClientSession.RunAsync(profile,"S-1-5-18",value=>{if(value)ready.TrySetResult();},stop.Token,_=>{},status.Observe,State);
            Exception? failure=null;
            try
            {
                var first=await Task.WhenAny(ready.Task,task,Task.Delay(TimeSpan.FromSeconds(95)));
                if(first!=ready.Task){if(first==task)await task;throw new TimeoutException("Session non établie");}
                Emit("connected",new{cycle,session=status.Read("Connected")});
                var observation=status.Read("Connected").Observation!;
                var iface=ManagedNativeInterface.Capture(observation.InterfaceIndex,IPAddress.Parse(profile.LocalIp));
                if(cycle==1)
                {
                    void CheckGrant(){if(task.IsCompleted || status.Read("Connected").Observation?.AuthorizationExpiresAt is not { } expiry || expiry<=DateTimeOffset.UtcNow)throw new UnauthorizedAccessException("Bail du banc inactif");}
                    await using(var dns=await ManagedNativeDns.ApplyAsync(iface,[profile.PeerIp],CheckGrant,CancellationToken.None))
                    {
                        dns.Check();Emit("dns_configuration_applied",new{desired=new[]{profile.PeerIp},observed=iface.Check().GetIPProperties().DnsAddresses.Select(a=>a.ToString()).ToArray()});
                    }
                    if(ManagedNativeDns.ConfiguredIpv4(iface.Check().GetIPProperties().DnsAddresses,false).Length!=0)throw new IOException("Retrait DNS non confirmé");
                    Emit("dns_configuration_removed");
                }
                int success=0;for(int i=0;i<3;i++)if(await ManagedNativeNetwork.ProbeAsync(iface,IPAddress.Parse(profile.PeerIp),CancellationToken.None))success++;
                Emit("client_probe",new{cycle,pingSuccess=success});if(success!=3)throw new IOException("Trafic incomplet");
                await Task.Delay(5000);
                if(cycle==2)
                {
                    Save("native-grant-wireguard.json",new{revoked=true});
                    try{await task.WaitAsync(TimeSpan.FromSeconds(20));throw new InvalidOperationException("Révocation ignorée");}
                    catch(UnauthorizedAccessException e){failure=e;Emit("revoked",new{cycle});}
                }
            }
            finally
            {
                stop.Cancel();
                try{await task.WaitAsync(TimeSpan.FromSeconds(30));}catch(OperationCanceledException){}catch(UnauthorizedAccessException)when(failure is not null){}
                status.End(failure,true);Emit("disconnected",new{cycle,session=status.Read("Idle")});
            }
        }
    }

    private sealed class LabDeadline : INativeAuthorization
    {
        private readonly long started=Stopwatch.GetTimestamp();
        public void Check(){if(Stopwatch.GetElapsedTime(started)>TimeSpan.FromMinutes(10))throw new UnauthorizedAccessException("Délai de banc expiré");}
    }
}
