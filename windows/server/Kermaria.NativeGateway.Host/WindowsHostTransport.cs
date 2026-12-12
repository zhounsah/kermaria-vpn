using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Transport;
using Kermaria.NativeGateway.WireGuard;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;

namespace Kermaria.NativeGateway.Host;

/// <summary>Composition native réelle. Aucun fournisseur simulé ni shell/arbitrage d'IP client dans le service.</summary>
internal sealed class WindowsHostTransport : INativeHostTransport, IRrasLifecycleAuthority, IExclusiveProtocolAuthority
{
    private readonly NativeGatewayRuntimeConfig config;
    private readonly Action<NativeBackendContext> admission;
    private readonly Action<Guid> revoke;
    private readonly WindowsBorrowedNativeNat nat;
    private readonly RrasTransportFacade? ras;
    private RrasTransportFacade Ras => ras ?? throw new UnauthorizedAccessException("Rôle RRAS non provisionné.");
    private readonly WireGuardSinglePeerBackend? wireGuard;
    private WireGuardSinglePeerBackend WireGuard => wireGuard ?? throw new UnauthorizedAccessException("WireGuard non provisionné.");
    private readonly ExclusiveProtocolGate? protocolGate;
    private readonly ExclusiveProtocolGateOptions? gateOptions;
    private readonly Action ensureBaseline;
    private readonly ConcurrentDictionary<Guid, Holder> holders = new();
    private volatile bool initialized;
    internal WindowsHostTransport(NativeGatewayRuntimeConfig config, Action<NativeBackendContext> admission, Action<Guid> revoke, Action ensureBaseline)
    {
        this.config=config;this.admission=admission;this.revoke=revoke;
        this.ensureBaseline=ensureBaseline;
        nat=new(config.BorrowedNatName,config.BorrowedNatPrefix);
        if (HostConfiguration.UsesRras(config))
        {
            var plan=new RrasTransportPlan(Environment.MachineName,config.ServerMachineId,config.Hub,config.RasPoolPrefix,config.RasGatewayIp,500,1701,config.ServerCertificateThumbprint,config.BorrowedNatName,config.BorrowedNatPrefix);
            gateOptions = CreateGateOptions(config, plan, ReadOwnedRole());
            protocolGate = new(gateOptions, this);
            var ikePrincipals = new PrivateIkePrincipalResolver(config);
            ras = HostConfiguration.AllowsProtocol(config, "l2tp_ipsec")
                ? RrasTransportFacade.CreateWindows(plan, this, ikePrincipals, PrivateIkePrincipalResolver.ReadPortPolicy(config))
                : RrasTransportFacade.CreateWindows(plan, this, ikePrincipals);
        }
        else if (!HostConfiguration.WireGuardOnly(config))
            throw new InvalidDataException("Le fournisseur IPsec dédié requiert sa propre inscription.");
        if (HostConfiguration.AllowsProtocol(config, "wireguard"))
            wireGuard = new(new(config.WireGuardLibraryPath, Convert.FromHexString(config.WireGuardLibrarySha256),
                config.WireGuardGatewayIp, config.WireGuardPoolPrefix, config.WireGuardListenPort, config.ServerCertificateThumbprint), admission, nat);
    }
    internal static ExclusiveProtocolGateOptions CreateGateOptions(NativeGatewayRuntimeConfig config,
        RrasTransportPlan plan, HostRoleOwnershipFile role) =>
        new(plan, role.OwnershipId, NativeHostLimits.CandidateGlobalLeases, role.IkeDeviceName, role.L2tpDeviceName)
        {
            PrivateStateRoot = config.StateRoot
        };

    internal async Task InitializeAsync(CancellationToken token)
    {
        CheckRuntimeFacts();
        if (HostConfiguration.AllowsProtocol(config, "wireguard"))
        {
            using var probe = await WindowsWireGuardEngine.CreateKeyPairAsync(config.WireGuardLibraryPath,
                Convert.FromHexString(config.WireGuardLibrarySha256), new SystemNativeAuthorization(), token);
            if (probe.PrivateKey.Length != 32 || probe.PublicKey.Length != 32)
                throw new CryptographicException("Sonde SDK WireGuard invalide.");
        }
        initialized=true;
    }
    internal static void EnsureNoExistingPpp()
    {
        var snapshot=new NativeRrasConnectionReader().Read();
        int activePpp=NetworkInterface.GetAllNetworkInterfaces().Count(n=>n.NetworkInterfaceType==NetworkInterfaceType.Ppp&&n.OperationalStatus==OperationalStatus.Up);
        using var scm=new ServiceController("RemoteAccess");
        if(AcceptStoppedMpr(snapshot.Projection.ErrorCode,scm.Status,activePpp))return;
        if(snapshot.ReadFailure is not null||snapshot.Projection.Status!=Kermaria.Rras.SessionReadStatus.Available||snapshot.Projection.Sessions.Count!=0||activePpp!=0)throw new UnauthorizedAccessException("Création du garde IPv6 PPP refusée avec sessions existantes/non observables.");
    }
    internal static bool AcceptStoppedMpr(uint? error,ServiceControllerStatus status,int activePpp)=>error==1062&&status==ServiceControllerStatus.Stopped&&activePpp==0;
    public void EnsureRuntimeReady()
    {
        if(!initialized)throw new InvalidOperationException("Backend natif non initialisé.");
        if (protocolGate?.GetStatus().Quarantined == true)
            throw new InvalidOperationException("Configuration du rôle natif en quarantaine.");
        CheckRuntimeFacts();
        if (gateOptions is not null)
        {
            foreach (var holder in holders.Values)
            {
                var receipt = holder.RoleReceipt ?? throw new InvalidOperationException("Reçu du rôle manquant.");
                var snapshot = RrasRoleSnapshotHelper.Read(gateOptions.Role);
                if (snapshot.ConnectionCount > 1 || holder.Protocol == "wireguard" && snapshot.ConnectionCount != 0 ||
                    snapshot.Ports.Count(p => p.DeviceName == gateOptions.IkeDeviceName) != receipt.Ikev2Ports ||
                    snapshot.Ports.Count(p => p.DeviceName == gateOptions.L2tpDeviceName) != receipt.L2tpPorts ||
                    snapshot.Ports.Any(p => p.DeviceName != gateOptions.IkeDeviceName && p.DeviceName != gateOptions.L2tpDeviceName))
                    throw new UnauthorizedAccessException("Exclusivité native du rôle perdue.");
            }
        }
        foreach(var holder in holders.Values.Where(h=>h.Active&&h.Last is not null))HostInterfaceIdentity.VerifyOwnedForwarding(holder.Last!);
    }
    private void CheckRuntimeFacts()
    {
        nat.EnsurePresent();
        if (protocolGate is not null)
        {
            using var service = new ServiceController("RemoteAccess");
            if (service.Status != ServiceControllerStatus.Running)
                throw new InvalidOperationException("Rôle RRAS non démarré.");
        }
        else if (Directory.EnumerateFileSystemEntries(config.StateRoot, "exclusive-protocol-owner.json").Any())
            throw new InvalidOperationException("Reçu de rôle en attente de récupération.");
        _ = ReadServerCertificateSha256(config.ServerCertificateThumbprint);
    }
    internal static string ReadServerCertificateSha256(string thumbprint)
    {
        using var certificates = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        certificates.Open(OpenFlags.ReadOnly);
        var found = certificates.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        try
        {
            if (found.Count != 1 || !found[0].HasPrivateKey || DateTime.UtcNow < found[0].NotBefore.ToUniversalTime() ||
                DateTime.UtcNow >= found[0].NotAfter.ToUniversalTime())
                throw new CryptographicException("Certificat serveur natif non disponible/expiré.");
            return found[0].GetCertHashString(HashAlgorithmName.SHA256);
        }
        finally { foreach (var cert in found) cert.Dispose(); }
    }
    public void ValidateOpenContext(NativeBackendContext context)
    {
        if (!HostConfiguration.AllowsProtocol(config, context.Protocol))
            throw new UnauthorizedAccessException("Protocole non provisionné sur la passerelle.");
    }
    public async Task<NativeHostTransportOpen> OpenAsync(NativeBackendContext context,CancellationToken token)
    {
        ValidateOpenContext(context);
        EnsureRuntimeReady();admission(context);
        if(holders.ContainsKey(context.LeaseId))throw new UnauthorizedAccessException("Lease transport déjà détenu.");
        ensureBaseline();
        ExclusiveProtocolReceipt? roleReceipt = null;
        if (protocolGate is not null)
        {
            roleReceipt = await protocolGate.AcquireProtocolAsync(context.Protocol, token);
            WriteRoleState(context.LeaseId, "held", roleReceipt);
        }
        if(context.Protocol=="wireguard")
        {
            if(holders.Values.Any(h=>h.Protocol=="wireguard"))throw new InvalidOperationException("wireguard-capacity-one-peer");
            var stage=await WireGuard.StageAsync(context,new(config.WireGuardFirstClientIp),token);
            var holder=new Holder(context.LeaseId,context.Protocol,null,stage.AssignedClientIp!,"provisioned-holder:"+Convert.ToHexString(SHA256.HashData(stage.SecretMaterial)),roleReceipt);
            if(!holders.TryAdd(context.LeaseId,holder)){CryptographicOperations.ZeroMemory(stage.SecretMaterial);throw new InvalidOperationException("Holder WireGuard concurrent.");}
            return new(holder,stage);
        }
        var opened=await Ras.OpenAsync(context,token);
        var rasHolder=new Holder(context.LeaseId,context.Protocol,opened.Holder,null,"",roleReceipt);
        if(!holders.TryAdd(context.LeaseId,rasHolder)){CryptographicOperations.ZeroMemory(opened.StageMaterial.SecretMaterial);throw new InvalidOperationException("Holder RRAS concurrent.");}
        return new(rasHolder,opened.StageMaterial);
    }
    public async Task<NativeHostCryptoBinding?> ObserveAsync(object value,string? nativeClientIp,CancellationToken token)
    {
        var holder=Own(value);
        if(holder.Protocol=="wireguard")
        {
            if(nativeClientIp is not null&&nativeClientIp!=holder.AssignedClient)throw new UnauthorizedAccessException("Source différente de l'allocation du fournisseur.");
            var observation=await WireGuard.QueryNativeAsync(holder.Id,token);
            if(observation.InterfaceLuid is null or 0||observation.ClientIp!=holder.AssignedClient||observation.PeerIp!=config.WireGuardGatewayIp)throw new UnauthorizedAccessException("Carte créée WireGuard non observée.");
            var guid=HostInterfaceIdentity.ReadGuid(observation.InterfaceLuid.Value);
            if(holder.PreparedGuid!=Guid.Empty&&holder.PreparedGuid!=guid)throw new UnauthorizedAccessException("Carte du holder remplacée.");
            holder.PreparedGuid=guid;
            NativeHostCryptoBinding proof;
            if(observation.Success)
            {
                var actual=await WireGuard.ObserveBindingAsync(holder.Id,holder.AssignedClient!,token);
                if(actual.InterfaceGuid!=guid||actual.InterfaceLuid!=observation.InterfaceLuid||!actual.ProtocolCreatedAfterStage||actual.Protocol!="wireguard")throw new UnauthorizedAccessException("Observation du peer créé différente.");
                var observedAt = DateTimeOffset.UtcNow;
                proof=new(holder.Id,actual.ClientIp,actual.PeerIp,actual.InterfaceLuid,actual.InterfaceGuid,actual.Protocol,actual.CryptoIdentityKind+":"+actual.ActualCryptoIdentity,true,true,observedAt);
                HostAudit.Log.WireGuardPeerObserved(holder.Id.ToString("D"), actual.InterfaceGuid.ToString("D"),
                    observedAt.ToUnixTimeMilliseconds(), actual.LastHandshake.ToUnixTimeMilliseconds(),
                    actual.TxBytes, actual.RxBytes);
            }
            else
            {
                if(holder.Last?.Authenticated==true)throw new UnauthorizedAccessException("Handshake du peer perdu.");
                // Pas une authentification : preuve de possession du holder configuré pour bootstrap seulement.
                proof=new(holder.Id,holder.AssignedClient!,config.WireGuardGatewayIp,observation.InterfaceLuid.Value,guid,"wireguard",holder.PreparedIdentity,false,true,DateTimeOffset.UtcNow);
            }
            holder.Last=proof;return proof;
        }
        var binding=nativeClientIp is null?await Ras.ObservePendingAsync(holder.Ras!,token):await Ras.ObserveAsync(holder.Ras!,nativeClientIp,token);
        if(binding is null)return null;
        if(binding.Protocol!=holder.Protocol||!binding.CreatedAfterStage||holder.Protocol=="l2tp_ipsec"&&binding.ActualCryptoIdentity.IpsecEvidence is null)throw new UnauthorizedAccessException("Protocole/crypto natifs non prouvés.");
        holder.RasBinding=binding;
        var identity=binding.ActualCryptoIdentity;
        var digest=Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new {identity.Kind,identity.Domain,identity.UserName,identity.AuthenticationProtocol,identity.EncryptionMethod,LocalCert=identity.IpsecEvidence?.LocalCertificateSha256,PeerCert=identity.IpsecEvidence?.PeerCertificateSha256})));
        var result=new NativeHostCryptoBinding(holder.Id,binding.ClientIp,binding.PeerIp,binding.InterfaceLuid,binding.InterfaceGuid,binding.Protocol,"ras:"+binding.RrasSessionId.ToString("D")+":"+digest,true,binding.CreatedAfterStage,binding.ObservedAt);
        holder.Last=result;return result;
    }
    public async Task ConfirmAsync(object value,NativeBackendContext active,NativeHostCryptoBinding binding,CancellationToken token)
    {
        var holder=Own(value);RequireCurrent(holder,binding);
        if(!binding.Authenticated)throw new UnauthorizedAccessException("Crypto non négociée.");
        if(holder.Protocol=="wireguard")_ = await WireGuard.ConfirmAsync(active,binding.ClientIp,token);
        else
        {
            holder.PendingContext=active;holder.PendingAssociation=Association(holder,active);
            var reply=await Ras.ConfirmAsync(holder.Ras!,active,holder.PendingAssociation,token);
            if(!reply.Success||reply.ClientIp!=binding.ClientIp||reply.PeerIp!=binding.PeerIp||reply.InterfaceLuid!=binding.InterfaceLuid)throw new UnauthorizedAccessException("Confirmation RRAS refusée.");
            holder.Association=holder.PendingAssociation;holder.PendingAssociation=null;holder.PendingContext=null;
        }
        HostInterfaceIdentity.EnableOwnedForwarding(binding);holder.Active=true;
    }
    public async Task RenewAsync(object value,NativeBackendContext active,NativeHostCryptoBinding binding,CancellationToken token)
    {
        var holder=Own(value);RequireCurrent(holder,binding);
        if(!holder.Active||!binding.Authenticated)throw new UnauthorizedAccessException("Session non confirmée.");
        HostInterfaceIdentity.VerifyOwnedForwarding(binding);
        if(holder.Protocol=="wireguard")await WireGuard.RenewAsync(active,token);
        else
        {
            holder.PendingContext=active;holder.PendingAssociation=Association(holder,active);
            var reply=await Ras.RenewAsync(holder.Ras!,active,holder.PendingAssociation,token);
            if(!reply.Success)throw new UnauthorizedAccessException("Renouvellement RRAS refusé.");
            holder.Association=holder.PendingAssociation;holder.PendingAssociation=null;holder.PendingContext=null;
        }
    }
    private static RrasCryptoAssociation Association(Holder h,NativeBackendContext context)
        => new(context.LeaseId,h.RasBinding!.RrasSessionId,context.Protocol,context.SubjectSid,context.ClientCertificateSha256,Guid.NewGuid().ToString("D"),context.ExpiresAt);
    public async Task CloseAsync(object value,CancellationToken token)
    {
        var holder=Own(value);
        if(!holder.NativeClosed){if(holder.Protocol=="wireguard")await WireGuard.StopAsync(holder.Id,token);else await Ras.CloseAsync(holder.Ras!,token);holder.NativeClosed=true;}
        if (protocolGate is not null)
        {
            var receipt = holder.RoleReceipt ?? throw new InvalidOperationException("Reçu du rôle manquant.");
            if (!holder.RoleReleased)
            {
                await protocolGate.ReleaseExactAsync(receipt, token);
                holder.RoleReleased = true;
            }
            WriteRoleState(holder.Id, "closed", receipt);
        }
        holders.TryRemove(holder.Id,out _);
    }
    private void WriteRoleState(Guid leaseId, string state, ExclusiveProtocolReceipt receipt) =>
        new FileHostLedgerStore(config.StateRoot).Write("host-exclusive-protocol.json",
            JsonSerializer.SerializeToUtf8Bytes(new
            {
                Schema = "kermaria-native-host-exclusive-v1", config.ServerMachineId, LeaseId = leaseId,
                State = state, Receipt = receipt
            }, ManagedNativeContract.Json));

    public void CheckOperation(NativeBackendRequest request,RrasTransportPlan plan)
    {
        if(request.Operation=="stop"&&holders.ContainsKey(request.LeaseId))return;
        if(request.Context is null)throw new UnauthorizedAccessException("Contexte broker absent.");admission(request.Context);
    }
    public void VerifyCryptoAssociation(NativeBackendContext context,RrasConnectionEvidence connection,RrasCryptoAssociation association)
    {
        if(!holders.TryGetValue(context.LeaseId,out var h)||(h.Association!=association&&h.PendingAssociation!=association)||h.RasBinding is not{}binding||h.Last is not{Authenticated:true}last||binding.RrasSessionId!=connection.SessionId||binding.ClientIp!=connection.ClientIp||binding.PeerIp!=connection.ServerIp||binding.InterfaceLuid!=connection.InterfaceLuid||binding.InterfaceGuid!=connection.InterfaceGuid||association.ClientCertificateSha256!=context.ClientCertificateSha256||association.SubjectSid!=context.SubjectSid||association.ExpiresAt<(h.PendingAssociation==association?h.PendingContext!.ExpiresAt:context.ExpiresAt)||DateTimeOffset.UtcNow-last.ObservedAt>TimeSpan.FromSeconds(5))throw new UnauthorizedAccessException("Association locale mTLS/session native non attestée.");
        admission(context);
    }
    public void RevokeAdmission(NativeBackendContext context,string reason)=>revoke(context.LeaseId);
    private HostRoleOwnershipFile ReadOwnedRole()
    {
        var r=PrivateIkePrincipalResolver.Read<HostRoleOwnershipFile>(Path.Combine(config.StateRoot,"native-rras-role-owner.json"));
        if(r.Schema!="kermaria-native-host-role-owner-v1"||r.Mode!=ManagedNativeContract.Mode||r.ServerMachineId!=config.ServerMachineId||r.Organization!=config.Organization||r.Hub!=config.Hub||r.MaxNativeLeases!=1||r.OwnershipId is not{Length:>0 and <=128}||r.OwnershipId.Any(char.IsControl)||string.IsNullOrWhiteSpace(r.IkeDeviceName)||string.IsNullOrWhiteSpace(r.L2tpDeviceName)||r.IkeDeviceName==r.L2tpDeviceName)throw new UnauthorizedAccessException("Preuve du rôle candidat détenu absente.");return r;
    }
    public void CheckOwnedRole(ExclusiveProtocolGateOptions options)
    {
        var r=ReadOwnedRole();
        if(options!=gateOptions||options.OwnershipId!=r.OwnershipId||options.MaxNativeLeases!=1||options.IkeDeviceName!=r.IkeDeviceName||options.L2tpDeviceName!=r.L2tpDeviceName)throw new UnauthorizedAccessException("Rôle RRAS extérieur au scope candidat.");
    }
    private Holder Own(object value)=>value is Holder h&&holders.TryGetValue(h.Id,out var actual)&&ReferenceEquals(h,actual)?h:throw new UnauthorizedAccessException("Holder transport étranger.");
    private static void RequireCurrent(Holder h,NativeHostCryptoBinding binding){if(h.Last!=binding)throw new UnauthorizedAccessException("Preuve transport non détenue.");HostInterfaceIdentity.Ensure(binding.InterfaceLuid,binding.InterfaceGuid);}
    public async ValueTask DisposeAsync(){var errors=new List<Exception>();try{if(wireGuard is not null)await wireGuard.DisposeAsync();}catch(Exception error){errors.Add(error);}try{if (ras is not null) await ras.DisposeAsync();}catch(Exception error){errors.Add(error);}initialized=false;if(errors.Count!=0)throw new AggregateException(errors);}
    private sealed class Holder(Guid id,string protocol,RrasTransportHolder?ras,string?client,string prepared,ExclusiveProtocolReceipt? roleReceipt)
    {
        internal readonly Guid Id=id;internal readonly string Protocol=protocol;internal readonly RrasTransportHolder?Ras=ras;internal readonly string?AssignedClient=client;internal readonly string PreparedIdentity=prepared;
        internal readonly ExclusiveProtocolReceipt? RoleReceipt=roleReceipt;
        internal Guid PreparedGuid;internal bool Active,NativeClosed,RoleReleased;internal NativeHostCryptoBinding?Last;internal RrasObservedBinding?RasBinding;internal RrasCryptoAssociation?Association,PendingAssociation;internal NativeBackendContext?PendingContext;
    }
    private sealed class SystemNativeAuthorization:INativeAuthorization
    {public void Check(){if(!System.Security.Principal.WindowsIdentity.GetCurrent().IsSystem)throw new UnauthorizedAccessException("SYSTEM requis pour sonde SDK.");}}
}

