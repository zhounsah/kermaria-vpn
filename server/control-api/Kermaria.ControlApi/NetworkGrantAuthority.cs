using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.NetworkAccess;
using Kermaria.Configuration;

public sealed record NetworkPeerBinding(string ClientId,string ClientCertificateSha256,string GatewayCertificateSha256,
    string ClientIp,string GatewayIp,string ClientMac,string GatewayMac,string Hub,uint ClientPort,uint GatewayPort,ushort Vlan,string? ComputerSid=null,string[]? AllowedWindowsUserSids=null, bool AllowInternetEgress=false);
public sealed record NetworkBindings(string Schema,string Organization,NetworkPeerBinding[] Peers,string? AllowedComputerGroupSid=null);
internal sealed record NetworkGrantSequence(string ClientId,long Sequence);
internal sealed record NetworkGrantSigningIdentity(ECDsa Key, IDisposable Owner) : IDisposable
{
    public void Dispose() => Owner.Dispose();
}

public sealed class NetworkGrantAuthority : IDisposable
{
    private readonly string root,bindingsPath,sequencesPath;
    private readonly NetworkAccessStore store;
    private readonly string organization;
    private readonly Func<DateTimeOffset,NetworkGrantSigningIdentity> signer;
    private readonly FileStream lease;
    private readonly Func<string,string,bool> computerGroupAuthorization;
    private readonly object gate=new();
    private readonly Dictionary<string,long> sequences=[];
    private byte[] sequenceHash;
    private static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web){RespectRequiredConstructorParameters=true,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,MaxDepth=8};
#if !COMMERCIAL_HOST
    internal NetworkGrantAuthority(string root,NetworkAccessStore store,string organization,Func<DateTimeOffset,UpdateOrderSigner> signer,Func<string,string,bool>? computerGroupAuthorization=null)
        : this(root, store, organization, now =>
        {
            var identity = signer(now);
            return new NetworkGrantSigningIdentity(identity.RenewalKey, identity);
        }, computerGroupAuthorization) { }
#endif
    internal NetworkGrantAuthority(string root,NetworkAccessStore store,string organization,
        Func<DateTimeOffset,NetworkGrantSigningIdentity> signer,Func<string,string,bool>? computerGroupAuthorization=null)
    {
        this.root=root;this.store=store;this.organization=organization;this.signer=signer;
        this.computerGroupAuthorization=computerGroupAuthorization??WindowsComputerGroupAuthorization.IsAuthorized;
        UpdateStorageProtection.CheckDirectory(root);bindingsPath=Path.Combine(root,"bindings.json");sequencesPath=Path.Combine(root,"grant-sequences.json");
        UpdateStorageProtection.CheckFile(bindingsPath);
        string lockPath=Path.Combine(root,"grant-sequences.lock");bool prior=File.Exists(lockPath);
        if(prior)UpdateStorageProtection.CheckFile(lockPath);
        lease=new FileStream(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough);
        try {
            if(!File.Exists(sequencesPath)){if(prior)throw new InvalidDataException("Journal de séquences perdu");using var created=new FileStream(sequencesPath,FileMode.CreateNew,FileAccess.Write,FileShare.Read);created.Write("[]"u8);created.Flush(true);}
            UpdateStorageProtection.CheckFile(sequencesPath);byte[] bytes=File.ReadAllBytes(sequencesPath);
            if(bytes.Length>1048576)throw new InvalidDataException("Journal de grants trop grand");
            foreach(var row in JsonSerializer.Deserialize<NetworkGrantSequence[]>(bytes,Json)??throw new InvalidDataException())
                if(!ManagedNativeContract.Id(row.ClientId)||row.Sequence<1||!sequences.TryAdd(row.ClientId,row.Sequence))throw new InvalidDataException("Séquences réseau invalides");
            sequenceHash=SHA256.HashData(bytes);
        }catch{lease.Dispose();throw;}
    }
    internal SignedNetworkGrant IssueWindows(string clientId,string userSid,DateTimeOffset now)
    {
        lock(gate) {
            UpdateStorageProtection.CheckFile(bindingsPath);
            byte[] data=File.ReadAllBytes(bindingsPath);
            if(data.Length>1048576)throw new InvalidDataException();
            using var document=JsonDocument.Parse(data);ConfigurationStore.Unique(document.RootElement);
            var bindings=document.Deserialize<NetworkBindings>(Json)??throw new InvalidDataException();
            var peer=bindings.Peers.SingleOrDefault(p=>p.ClientId==clientId)??throw new MachineAuthorizationDeniedException();
            if(peer.AllowedWindowsUserSids is not {Length:>0})throw new MachineAuthorizationDeniedException();
            return Issue(clientId,peer.ClientCertificateSha256,false,now,userSid);
        }
    }
    internal SignedNetworkGrant Issue(string clientId,string presentedCertificateSha256,bool gateway,DateTimeOffset now,string? windowsUserSid=null)
    {
        lock(gate) {
            UpdateStorageProtection.CheckDirectory(root);UpdateStorageProtection.CheckFile(bindingsPath);UpdateStorageProtection.CheckFile(sequencesPath);
            if(!CryptographicOperations.FixedTimeEquals(sequenceHash,SHA256.HashData(File.ReadAllBytes(sequencesPath))))throw new InvalidDataException("Séquences modifiées");
            byte[] data=File.ReadAllBytes(bindingsPath);if(data.Length>1048576)throw new InvalidDataException("Bindings trop grands");
            using var document=JsonDocument.Parse(data);ConfigurationStore.Unique(document.RootElement);
            var bindings=document.Deserialize<NetworkBindings>(Json)??throw new InvalidDataException("Bindings absents");
            if(bindings.Schema!="kermaria-network-bindings-v1"||bindings.Organization!=organization||bindings.Peers is null||bindings.Peers.Length>256||
                bindings.Peers.Select(p=>p.ClientId).Distinct().Count()!=bindings.Peers.Length)throw new InvalidDataException("Bindings invalides");
            var binding=bindings.Peers.SingleOrDefault(p=>p.ClientId==clientId)??throw new MachineAuthorizationDeniedException();
            string expected=gateway?binding.GatewayCertificateSha256:binding.ClientCertificateSha256;
            if(!expected.Equals(presentedCertificateSha256,StringComparison.OrdinalIgnoreCase))throw new MachineAuthorizationDeniedException();
            RequireWindowsUser(binding.AllowedWindowsUserSids,windowsUserSid,gateway);
            WindowsComputerGroupAuthorization.RequireAuthorization(bindings.AllowedComputerGroupSid,binding.ComputerSid,computerGroupAuthorization);
            var resolved=store.Resolve(clientId,binding.ClientCertificateSha256,now);
            if(resolved.Status=="denied"||resolved.Prefixes.Length==0)throw new MachineAuthorizationDeniedException();
            long sequence=checked(sequences.GetValueOrDefault(clientId)+1);
            var grant=new NetworkGrant("kermaria-vpn-network-grant-v1",organization,clientId,binding.ClientCertificateSha256,binding.GatewayCertificateSha256,
                resolved.Revision,sequence,now.AddSeconds(-30),now.AddMinutes(10),binding.ClientIp,binding.GatewayIp,binding.ClientMac,binding.GatewayMac,binding.Hub,
                binding.ClientPort,binding.GatewayPort,binding.Vlan,resolved.Prefixes,binding.AllowInternetEgress);
            NetworkGrantVerifier.Validate(grant,now);
            using var key=signer(now);var signed=NetworkGrantVerifier.Sign(grant,key.Key,now);
            sequences[clientId]=sequence;
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(sequences.OrderBy(p=>p.Key).Select(p=>new NetworkGrantSequence(p.Key,p.Value)).ToArray(),Json);
            string temporary=Path.Combine(root,".grant-sequences-"+Guid.NewGuid().ToString("N")+".tmp");
            using(var output=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None,4096,FileOptions.WriteThrough)){output.Write(bytes);output.Flush(true);}
            UpdateStorageProtection.CheckFile(temporary);File.Replace(temporary,sequencesPath,null);sequenceHash=SHA256.HashData(bytes);
            return signed;
        }
    }
    internal static void RequireWindowsUser(string[]? allowed,string? sid,bool gateway)
    {
        if(!gateway && allowed is not null && (sid is null || !allowed.Contains(sid,StringComparer.Ordinal)))throw new MachineAuthorizationDeniedException();
    }
    internal NativeWindowsAccess ResolveNativeUser(System.Security.Principal.WindowsIdentity identity, string clientId, string protocol, DateTimeOffset now)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        lock (gate)
        {
            var bindings = ReadNativeBindings();
            var peer = bindings.Peers.SingleOrDefault(p => p.ClientId == clientId) ?? throw new MachineAuthorizationDeniedException();
            return NativeWindowsAuthorization.Resolve(identity, organization, bindings, store, clientId,
                peer.ClientCertificateSha256, protocol, now, computerGroupAuthorization);
        }
    }
    internal NativeWindowsAccess ResolveNativeAssertion(ManagedNativeUserAuthorization user, string peerCertificateSha256, DateTimeOffset now)
    {
        // Called only after the assertion signature/schema/lifetime and mTLS have been verified.
        lock (gate)
            return NativeWindowsAuthorization.ResolveCore(true, false, "Kerberos", user.SubjectSid, organization,
                ReadNativeBindings(), store, user.ClientId, peerCertificateSha256, user.Protocol, now, computerGroupAuthorization);
    }
    internal (NativeWindowsAccess Access, long Sequence) SequenceNativeUser(System.Security.Principal.WindowsIdentity identity,
        string clientId, string protocol, DateTimeOffset now)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        lock (gate)
        {
            var access = ResolveNativeUser(identity, clientId, protocol, now);
            var signed = IssueWindows(clientId, access.SubjectSid, now);
            using var key = signer(now);
            var verified = NetworkGrantVerifier.Verify(signed, Convert.ToBase64String(key.Key.ExportSubjectPublicKeyInfo()),
                clientId, access.ClientCertificateSha256, now);
            if (verified.Hub != access.Hub || verified.ConfigurationRevision != access.PolicyRevision || !verified.AllowedPrefixes.SequenceEqual(access.AllowedPrefixes))
                throw new MachineAuthorizationDeniedException();
            return (access, verified.GrantSequence);
        }
    }
    internal ManagedNativeEnvelope SignNative<T>(T value, DateTimeOffset now)
    { lock (gate) { using var key = signer(now); return ManagedNativeContract.Sign(value, key.Key); } }
    internal SignedNetworkGrant IssuePasswordL3(PasswordNetworkGrant grant, DateTimeOffset now)
    {
        lock (gate)
        {
            if (grant.Organization != organization) throw new MachineAuthorizationDeniedException();
            UpdateStorageProtection.CheckDirectory(root);
            using var key = signer(now);
            return PasswordNetworkGrantVerifier.Sign(grant, key.Key, now);
        }
    }
    internal string NativePublicKey(DateTimeOffset now)
    { lock (gate) { using var key = signer(now); return Convert.ToBase64String(key.Key.ExportSubjectPublicKeyInfo()); } }
    private NetworkBindings ReadNativeBindings()
    {
        UpdateStorageProtection.CheckDirectory(root); UpdateStorageProtection.CheckFile(bindingsPath);
        byte[] bytes = File.ReadAllBytes(bindingsPath);
        if (bytes.Length > 1048576) throw new InvalidDataException("Rattachements natifs trop grands");
        using var document = JsonDocument.Parse(bytes); ConfigurationStore.Unique(document.RootElement);
        return document.Deserialize<NetworkBindings>(Json) ?? throw new InvalidDataException("Rattachements natifs absents");
    }
    public void Dispose()=>lease.Dispose();
}
