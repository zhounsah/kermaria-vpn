using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Kermaria.NativeGateway.Policy;

namespace Kermaria.NativeGateway.Host;

internal sealed class HostCoordinator : IAsyncDisposable
{
    private readonly NativeGatewayRuntimeConfig config;
    private readonly HostLedger ledger;
    private readonly IHostAdmission admission;
    private readonly INativeHostTransport transport;
    private readonly TimeProvider clock;
    private readonly Action<ulong,Guid> checkInterface;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly ConcurrentDictionary<Guid, Entry> entries = new();
    private readonly CancellationTokenSource stop = new();
    private readonly Task monitor;
    private readonly string[] provisionedProtocols;
    private volatile bool quiescing;
    private string? fault;
    internal HostCoordinator(NativeGatewayRuntimeConfig config, HostLedger ledger, IHostAdmission admission, INativeHostTransport transport, TimeProvider? clock = null, Action<ulong,Guid>? checkInterface = null)
    {
        this.config = config; this.ledger = ledger; this.admission = admission; this.transport = transport; this.clock = clock ?? TimeProvider.System;
        provisionedProtocols = config.EnabledProtocols is null ? ["ikev2", "l2tp_ipsec", "wireguard"] : (string[])config.EnabledProtocols.Clone();
        if (ledger.Protocols is { } previous && previous.Enabled.Any(protocol => !provisionedProtocols.Contains(protocol, StringComparer.Ordinal)))
            throw new InvalidDataException("Le provisionnement ne couvre plus les protocoles enregistrés.");
        this.checkInterface = checkInterface ?? HostInterfaceIdentity.Ensure;
        if (ledger.Unclosed.Length != 0) throw new InvalidDataException("Baux non clos dans le journal : reprise des preuves/ressources requise, aucun reset.");
        transport.EnsureRuntimeReady(); admission.EnsureIntact();
        monitor = MonitorAsync();
    }
    internal void ValidateTransportContext(NativeBackendContext context)
    {
        if (!entries.TryGetValue(context.LeaseId, out var entry) || entry.Closing || !Same(entry.Context, context) && (entry.Pending is null || !Same(entry.Pending, context))) throw new UnauthorizedAccessException("Contexte transport étranger.");
        CheckLive(entry);
    }
    internal void Revoke(Guid leaseId) { if (entries.TryGetValue(leaseId, out var entry)) { entry.Closing = true; CloseAdmission(entry); } }
    public async Task<byte[]> HandleAsync(NativeBackendRequest input, bool systemCaller, CancellationToken cancellationToken)
    {
        var request = Freeze(input); ValidateRequest(request);
        if (!systemCaller && request.Operation is not ("status" or "protocols")) throw new UnauthorizedAccessException("Le broker SYSTEM local est requis.");
        await gate.WaitAsync(cancellationToken);
        try
        {
            // Un administrateur local peut lire l'état, mais ne reçoit jamais une réponse stage mise en cache.
            if (request.Operation == "status") return Encode(Status()); // Lecture sans effet : pas de croissance du journal à chaque polling.
            if (request.Operation == "protocols") return Encode(ProtocolStatus());
            string digest = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(request, ManagedNativeContract.Json)));
            byte[]? cached = ledger.Begin(request.RequestId, digest);
            if (cached is not null)
            {
                if (request.Operation == "status") { CryptographicOperations.ZeroMemory(cached); return Encode(Status()); }
                if (request.Operation is "open" or "confirm" or "renew")
                {
                    try { var current = Get(request.LeaseId); CheckLive(current); if (request.Context is null || !Same(current.Context, request.Context) || request.Operation == "open" && current.Active) throw new UnauthorizedAccessException("Réponse idempotente hors bail/phase."); }
                    catch { CryptographicOperations.ZeroMemory(cached); throw; }
                }
                return cached;
            }
            NativeBackendReply reply;
            // A rejected new open must not tear down a holder that was already
            // present when this request entered the serialized coordinator.
            Entry? existingBeforeOpen = request.Operation == "open" && entries.TryGetValue(request.LeaseId, out var existing)
                ? existing : null;
            try
            {
                reply = request.Operation switch
                {
                    "status" => Status(),
                    "open" => await OpenAsync(request, cancellationToken),
                    "confirm" => await ConfirmAsync(request, cancellationToken),
                    "renew" => await RenewAsync(request, cancellationToken),
                    "close" => await CloseRequestAsync(request.LeaseId, cancellationToken),
                    "prepare-shutdown" => await PrepareShutdownAsync(cancellationToken),
                    "set-protocols" => SetProtocols(request),
                    _ => throw new InvalidDataException("Opération refusée.")
                };
            }
            catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException)
            {
                HostAudit.Log.Resource("request.failure", request.RequestId.ToString("D"), error.HResult);
                if (request.LeaseId != Guid.Empty && entries.TryGetValue(request.LeaseId, out var entry) &&
                    (request.Operation != "open" || !ReferenceEquals(entry, existingBeforeOpen)))
                {
                    try { await CloseEntryAsync(entry, CancellationToken.None); }
                    catch { SetFault("transport-cleanup-unconfirmed"); }
                }
                reply = new(false, error is UnauthorizedAccessException or InvalidDataException ? "request-rejected" : "operation-failed");
            }
            byte[] bytes = Encode(reply);
            try { ledger.Complete(request.RequestId, digest, bytes); }
            catch { CryptographicOperations.ZeroMemory(bytes); SetFault("durable-ledger-write-failed"); throw; }
            finally { if (reply.Stage is not null) CryptographicOperations.ZeroMemory(reply.Stage.SecretMaterial); }
            HostAudit.Log.Resource("request." + request.Operation + "." + reply.State, request.LeaseId.ToString("D"), ledger.Sequence);
            return bytes;
        }
        catch { if (ledger.Failed) SetFault("durable-state-unavailable"); throw; }
        finally { gate.Release(); }
    }
    private NativeBackendReply Status()
    {
        if (quiescing) return new(false, "prepared-shutdown");
        if (fault is not null) return new(false, fault);
        try { admission.EnsureIntact(); transport.EnsureRuntimeReady(); return new(true, "ready"); }
        catch { SetFault("native-state-unavailable"); return new(false, "native-state-unavailable"); }
    }
    private async Task<NativeBackendReply> OpenAsync(NativeBackendRequest request, CancellationToken token)
    {
        var context = request.Context!;
        if (!EnabledProtocols().Contains(context.Protocol, StringComparer.Ordinal)) return new(false, "native-protocol-disabled");
        RequireReady(); ValidateContext(context, TimeSpan.FromSeconds(115));
        if (entries.Count >= NativeHostLimits.CandidateGlobalLeases) return new(false, "native-capacity-one-lease");
        transport.ValidateOpenContext(context);
        ledger.Lease(context.LeaseId, context.ClientId, "opening", context);
        var entry = new Entry(context, clock); entries[context.LeaseId] = entry;
        NativeHostTransportOpen opened;
        try { opened = await transport.OpenAsync(context, token); }
        catch { entry.Closing = true; SetFault("transport-open-unconfirmed-recovery-required"); throw; }
        entry.Holder = opened.Holder;
        try
        {
        entry.Stage = opened.Stage with { SecretMaterial = [] };
        ValidateStage(context, opened.Stage);
        if (context.Protocol == "openvpn")
            entry.OpenVpnStageSecretSha256 = OpenVpnPeerEvidence.StageSecretDigest(opened.Stage.SecretMaterial);
        ledger.Lease(context.LeaseId, context.ClientId, "staged", context, entry.Stage);
        var proof = await transport.ObserveAsync(entry.Holder, opened.Stage.AssignedClientIp, token);
        if (proof is not null) { ValidateProof(entry, proof, authenticated: false); entry.Proof = proof; entry.ProofAt = clock.GetTimestamp(); ledger.Lease(context.LeaseId, context.ClientId, "staged", context, entry.Stage, proof); await InstallBootstrapAsync(entry, token); }
        return new(true, "staged", opened.Stage);
        }
        catch { CryptographicOperations.ZeroMemory(opened.Stage.SecretMaterial); throw; }
    }
    private async Task<NativeBackendReply> ConfirmAsync(NativeBackendRequest request, CancellationToken token)
    {
        RequireReady(); var entry = Get(request.LeaseId);
        if (entry.Active || entry.Holder is null) throw new UnauthorizedAccessException("Stage absent ou déjà confirmé.");
        CheckLive(entry); var context = request.Context!; ValidateContext(context, TimeSpan.FromSeconds(60));
        if (!Same(entry.Context, context)) throw new UnauthorizedAccessException("Confirmation hors contexte de stage.");
        var proof = await transport.ObserveAsync(entry.Holder, request.ClientIp, token) ?? throw new UnauthorizedAccessException("Preuve native absente.");
        ValidateProof(entry, proof, authenticated: true);
        if (proof.ClientIp != request.ClientIp || proof.PeerIp != request.LocalIp) throw new UnauthorizedAccessException("Source/destination HTTP native différente.");
        entry.Pending = context;
        await transport.ConfirmAsync(entry.Holder, context, proof, token);
        entry.Refresh(context, clock); entry.Pending = null; entry.Proof = proof; entry.ProofAt = clock.GetTimestamp(); entry.Active = true;
        CloseAdmission(entry);
        entry.Permit = admission.Permit(proof, context, Authorization(entry, true), Lifetime(entry));
        ledger.Lease(context.LeaseId, context.ClientId, "active", context, entry.Stage, entry.Proof);
        if (context.Protocol == "openvpn")
        {
            admission.EnsureLease(entry.Permit);
            HostAudit.Log.OpenVpnAdmissionObserved(context.LeaseId.ToString("D"), "active");
        }
        return new(true, "active", ClientIp: proof.ClientIp, PeerIp: proof.PeerIp, InterfaceLuid: proof.InterfaceLuid);
    }
    private async Task<NativeBackendReply> RenewAsync(NativeBackendRequest request, CancellationToken token)
    {
        RequireReady(); var entry = Get(request.LeaseId);
        if (!entry.Active || entry.Holder is null) throw new UnauthorizedAccessException("Bail non actif.");
        CheckLive(entry); var context = request.Context!; ValidateContext(context, TimeSpan.FromSeconds(60));
        if (!Same(entry.Context, context) || context.ExpiresAt <= entry.Context.ExpiresAt) throw new UnauthorizedAccessException("Renouvellement d'identité/politique différent ou échéance non avancée.");
        var proof = await transport.ObserveAsync(entry.Holder, request.ClientIp, token) ?? throw new UnauthorizedAccessException("Preuve renouvelée absente.");
        ValidateProof(entry, proof, true);
        if (proof.ClientIp != request.ClientIp || proof.PeerIp != request.LocalIp) throw new UnauthorizedAccessException("Renouvellement hors canal natif.");
        CloseAdmission(entry); // Aucun ancien permis ne survit à une erreur de renouvellement.
        entry.Pending = context;
        await transport.RenewAsync(entry.Holder, context, proof, token);
        entry.Refresh(context, clock); entry.Pending = null; entry.Proof = proof; entry.ProofAt = clock.GetTimestamp();
        entry.Permit = admission.Permit(proof, context, Authorization(entry, true), Lifetime(entry));
        ledger.Lease(context.LeaseId, context.ClientId, "active", context, entry.Stage, entry.Proof);
        if (context.Protocol == "openvpn")
        {
            admission.EnsureLease(entry.Permit);
            HostAudit.Log.OpenVpnAdmissionObserved(context.LeaseId.ToString("D"), "active");
        }
        return new(true, "active", ClientIp: proof.ClientIp, PeerIp: proof.PeerIp, InterfaceLuid: proof.InterfaceLuid);
    }
    private async Task<NativeBackendReply> CloseRequestAsync(Guid id, CancellationToken token)
    {
        // Nettoyage admis même pour un stage expiré/non confirmé ; jamais besoin d'un grant de données.
        if (!entries.TryGetValue(id, out var entry)) return ledger.IsClosed(id) ? new(true, "closed") : new(false, "lease-not-owned");
        await CloseEntryAsync(entry, token); return new(true, "closed");
    }
    private async Task CloseEntryAsync(Entry entry, CancellationToken token)
    {
        entry.Closing = true;
        var errors=new List<Exception>();
        try{CloseAdmission(entry);}catch(Exception error){errors.Add(error);}
        try{ledger.Lease(entry.Context.LeaseId,entry.Context.ClientId,"closing");}catch(Exception error){errors.Add(error);}
        bool nativeClosed=false;
        try{if(entry.Holder is null)throw new InvalidOperationException("Intention transport sans holder : récupération explicite nécessaire.");await transport.CloseAsync(entry.Holder,token);nativeClosed=true;}catch(Exception error){errors.Add(error);}
        if(nativeClosed)
        {
            try{ledger.Lease(entry.Context.LeaseId,entry.Context.ClientId,"closed");entries.TryRemove(entry.Context.LeaseId,out _);}catch(Exception error){errors.Add(error);}
        }
        if(errors.Count!=0)throw new AggregateException(errors);
        if (entry.Context.Protocol == "openvpn")
            HostAudit.Log.OpenVpnAdmissionObserved(entry.Context.LeaseId.ToString("D"), "closed");
    }
    private async Task<NativeBackendReply> PrepareShutdownAsync(CancellationToken token)
    {
        quiescing = true;
        var errors=new List<Exception>();
        foreach (var entry in entries.Values) { entry.Closing = true; try{CloseAdmission(entry);}catch(Exception error){errors.Add(error);} }
        foreach (var entry in entries.Values.ToArray()) try{await CloseEntryAsync(entry,token);}catch(Exception error){errors.Add(error);}
        if(errors.Count!=0)throw new AggregateException(errors);
        return new(true, "prepared-shutdown");
    }
    private async Task InstallBootstrapAsync(Entry entry, CancellationToken token)
    {
        var proof = entry.Proof ?? throw new UnauthorizedAccessException("Aucune liaison crypto native.");
        var lifetime = Lifetime(entry); if (lifetime > TimeSpan.FromSeconds(55)) lifetime = TimeSpan.FromSeconds(55);
        entry.Bootstrap = admission.Bootstrap(proof, Authorization(entry, false), lifetime);
        entry.BootstrapAt = clock.GetTimestamp();
        if (entry.Context.Protocol == "openvpn")
        {
            if (transport is not IOpenVpnBootstrapTransport managed) throw new UnauthorizedAccessException("Bootstrap Community non raccordé.");
            void VerifyBootstrap()
            {
                CheckLive(entry);
                if (entry.Bootstrap is null) throw new UnauthorizedAccessException("Bootstrap Community perdu.");
                admission.EnsureLease(entry.Bootstrap);
                checkInterface(proof.InterfaceLuid, proof.InterfaceGuid);
            }
            VerifyBootstrap();
            await managed.AcknowledgeBootstrapAsync(entry.Holder!, proof, VerifyBootstrap, token);
            VerifyBootstrap();
            HostAudit.Log.OpenVpnAdmissionObserved(entry.Context.LeaseId.ToString("D"), "bootstrap");
        }
    }
    private HostPeerAuthorization Authorization(Entry entry, bool fullGrant) => new(entry.Context.ClientCertificateSha256,
        () => { CheckLive(entry); if (fullGrant && !entry.Active) throw new UnauthorizedAccessException("Confirmation mTLS manquante."); },
        (client, luid, cert) =>
        {
            var proof = entry.Proof ?? throw new UnauthorizedAccessException("Preuve native perdue.");
            if (client.ToString() != proof.ClientIp + "/32" || luid != proof.InterfaceLuid || cert != entry.Context.ClientCertificateSha256 || proof.InterfaceGuid == Guid.Empty || clock.GetElapsedTime(entry.ProofAt) > TimeSpan.FromSeconds(3) || fullGrant && !proof.Authenticated) throw new UnauthorizedAccessException("Liaison principal/source/crypto périmée.");
            OpenVpnPeerEvidence.Verify(entry.Context, proof, null, entry.Stage?.AssignedClientIp, entry.OpenVpnStageSecretSha256);
            checkInterface(proof.InterfaceLuid, proof.InterfaceGuid);
        });
    private async Task MonitorAsync()
    {
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500), clock, stop.Token);
                await gate.WaitAsync(stop.Token);
                try
                {
                    try { admission.EnsureIntact(); transport.EnsureRuntimeReady(); } catch { SetFault("native-monitor-state-lost"); }
                    foreach (var entry in entries.Values.ToArray())
                    {
                        try
                        {
                            if (fault is not null || quiescing || entry.Closing) { await CloseEntryAsync(entry, CancellationToken.None); continue; }
                            CheckLive(entry);
                            if (entry.Holder is null) throw new UnauthorizedAccessException("Holder absent.");
                            var proof = await transport.ObserveAsync(entry.Holder, entry.Proof?.ClientIp ?? entry.Stage?.AssignedClientIp, stop.Token);
                            if (proof is null) { if (entry.Active || entry.Proof is not null) throw new UnauthorizedAccessException("Session crypto disparue."); continue; }
                            bool newProof=entry.Proof is null || entry.Proof.Authenticated!=proof.Authenticated || entry.Proof.ActualCryptoIdentity!=proof.ActualCryptoIdentity;
                            ValidateProof(entry, proof, entry.Active); entry.Proof = proof; entry.ProofAt = clock.GetTimestamp();
                            if(newProof)ledger.Lease(entry.Context.LeaseId,entry.Context.ClientId,entry.Active?"active":"staged",entry.Context,entry.Stage,proof);
                            if(entry.Active) { if(entry.Permit is null) throw new UnauthorizedAccessException("Permission active absente."); admission.EnsureLease(entry.Permit); }
                            else if(entry.Bootstrap is not null) { try { admission.EnsureLease(entry.Bootstrap); } catch { Interlocked.Exchange(ref entry.Bootstrap,null)?.Dispose(); } }
                            if (!entry.Active && (entry.Bootstrap is null || proof.Authenticated && clock.GetElapsedTime(entry.BootstrapAt) > TimeSpan.FromSeconds(40))) { CloseAdmission(entry); await InstallBootstrapAsync(entry, stop.Token); }
                        }
                        catch (Exception error) when (error is not OperationCanceledException)
                        {
                            HostAudit.Log.Resource("lease.monitor.close", entry.Context.LeaseId.ToString("D"), error.HResult);
                            try { await CloseEntryAsync(entry, CancellationToken.None); } catch { SetFault("transport-cleanup-unconfirmed"); }
                        }
                    }
                }
                finally { gate.Release(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }
    private void CheckLive(Entry entry)
    {
        if (entry.Closing || quiescing || fault is not null || clock.GetUtcNow() >= entry.Context.ExpiresAt || clock.GetElapsedTime(entry.Started) >= entry.Duration) throw new UnauthorizedAccessException("Contexte natif expiré/révoqué.");
    }
    private TimeSpan Lifetime(Entry entry) => entry.Duration - clock.GetElapsedTime(entry.Started);
    private void RequireReady() { if (Status() is not { Success: true, State: "ready" }) throw new UnauthorizedAccessException("Host non prêt."); }
    private Entry Get(Guid id) => entries.TryGetValue(id, out var e) ? e : throw new UnauthorizedAccessException("Bail non détenu.");
    private void SetFault(string reason) { Interlocked.CompareExchange(ref fault, reason, null); foreach (var entry in entries.Values) { entry.Closing = true; try { CloseAdmission(entry); } catch(Exception error) { HostAudit.Log.Resource("admission-close-failed", entry.Context.LeaseId.ToString("D"), error.HResult); } } }
    private static void CloseAdmission(Entry entry)
    {
        var errors = new List<Exception>();
        try { Interlocked.Exchange(ref entry.Permit, null)?.Dispose(); } catch(Exception error) { errors.Add(error); }
        try { Interlocked.Exchange(ref entry.Bootstrap, null)?.Dispose(); } catch(Exception error) { errors.Add(error); }
        if(errors.Count != 0) throw new AggregateException(errors);
    }
    private void ValidateContext(NativeBackendContext c, TimeSpan max)
    {
        var now = clock.GetUtcNow();
        if (c.LeaseId == Guid.Empty || c.MachineId == Guid.Empty || c.Organization != config.Organization ||
            c.Hub != config.Hub || !ManagedNativeContract.Id(c.ClientId) ||
            !(ManagedNativeContract.Protocol(c.Protocol) ||
                c.Protocol == "openvpn" && transport is IOpenVpnBootstrapTransport &&
                provisionedProtocols.Contains(c.Protocol, StringComparer.Ordinal)) ||
            !ManagedNativeContract.Sid(c.SubjectSid) || !ManagedNativeContract.Hash(c.ClientCertificateSha256) ||
            c.PolicyRevision <= 0 || c.ExpiresAt.Offset != TimeSpan.Zero || c.ExpiresAt <= now || c.ExpiresAt - now > max)
            throw new UnauthorizedAccessException("Contexte Host hors portée.");
        _ = ManagedNativeContract.Address(c.TransportClientIp);
        ManagedNativeContract.ValidateBackendRights(c, c.Protocol == "wireguard" ? config.WireGuardPoolPrefix : config.RasPoolPrefix);
        var plan = HostConfiguration.Plan(config);
        foreach (var allowed in c.AllowedPrefixes.Select(Ipv4Prefix.Parse)) if (allowed.Length == 0 || plan.Pools.Any(allowed.Overlaps) || plan.ExistingPointToPoint.Any(allowed.Overlaps)) throw new UnauthorizedAccessException("Droits recouvrant les réservations.");
    }
    private void ValidateStage(NativeBackendContext context, NativeBackendStage stage)
    {
        string gateway = context.Protocol == "wireguard" ? config.WireGuardGatewayIp : config.RasGatewayIp;
        string pool = context.Protocol == "wireguard" ? config.WireGuardPoolPrefix : config.RasPoolPrefix;
        if (stage.PeerIp != gateway || stage.ClientPool != pool || stage.EndpointPort == 0 || !stage.ServerCertificateThumbprint.Equals(config.ServerCertificateThumbprint, StringComparison.OrdinalIgnoreCase) || stage.SecretMaterial.Length > 8192 || context.Protocol is ("wireguard" or "openvpn") && stage.AssignedClientIp is null || context.Protocol == "l2tp_ipsec" && string.IsNullOrWhiteSpace(stage.UserName)) throw new InvalidDataException("Stage fournisseur incohérent.");
        if (context.Protocol == "openvpn" ?
            stage.OpenVpnServerCertificateSha256 is not { } pin || !ManagedNativeContract.Hash(pin) :
            stage.OpenVpnServerCertificateSha256 is not null)
            throw new InvalidDataException("Empreinte serveur Community incohérente.");
    }
    private void ValidateProof(Entry entry, NativeHostCryptoBinding proof, bool authenticated)
    {
        var c = entry.Context; string gateway = c.Protocol == "wireguard" ? config.WireGuardGatewayIp : config.RasGatewayIp;
        OpenVpnPeerEvidence.Verify(c, proof, entry.Proof, entry.Stage?.AssignedClientIp, entry.OpenVpnStageSecretSha256);
        if (proof.UsesWintun != (config.WindowsIpsecRegistrationSha256 is not null && c.Protocol is ("l2tp_ipsec" or "ikev2")))
            throw new UnauthorizedAccessException("Native adapter type differs from the selected provider.");
        var pool = Ipv4Prefix.Parse(c.Protocol == "wireguard" ? config.WireGuardPoolPrefix : config.RasPoolPrefix);
        var ip = Ipv4Prefix.Parse(proof.ClientIp + "/32");
        var first=Ipv4Prefix.Parse((c.Protocol=="wireguard"?config.WireGuardFirstClientIp:config.RasFirstClientIp)+"/32");
        var last=Ipv4Prefix.Parse((c.Protocol=="wireguard"?config.WireGuardLastClientIp:config.RasLastClientIp)+"/32");
        if (proof.LeaseId != c.LeaseId || proof.Protocol != c.Protocol || proof.InterfaceLuid == 0 || proof.InterfaceGuid == Guid.Empty || proof.PeerIp != gateway || !pool.Contains(ip.Network) || ip.Network<first.Network || ip.Network>last.Network || proof.ClientIp == gateway || !proof.CreatedAfterStage || string.IsNullOrWhiteSpace(proof.ActualCryptoIdentity) || authenticated && !proof.Authenticated || proof.ObservedAt > clock.GetUtcNow() || clock.GetUtcNow() - proof.ObservedAt > TimeSpan.FromSeconds(5)) throw new UnauthorizedAccessException("Preuve native insuffisante.");
        if (entry.Proof is { } old && (old.ClientIp != proof.ClientIp || old.PeerIp != proof.PeerIp || old.InterfaceLuid != proof.InterfaceLuid || old.InterfaceGuid != proof.InterfaceGuid || old.Authenticated && old.ActualCryptoIdentity != proof.ActualCryptoIdentity)) throw new UnauthorizedAccessException("Identité de session/interface modifiée.");
    }
    private static bool Same(NativeBackendContext a, NativeBackendContext b) => a.LeaseId == b.LeaseId && a.Organization == b.Organization && a.ClientId == b.ClientId && a.Hub == b.Hub && a.Protocol == b.Protocol && a.MachineId == b.MachineId && a.SubjectSid == b.SubjectSid && a.ClientCertificateSha256 == b.ClientCertificateSha256 && a.PolicyRevision == b.PolicyRevision && a.TransportClientIp == b.TransportClientIp && a.AllowedPrefixes.SequenceEqual(b.AllowedPrefixes) && a.DnsServers.SequenceEqual(b.DnsServers);
    private string[] EnabledProtocols() => ledger.Protocols?.Enabled ??
        (config.WindowsIpsecRegistrationSha256 is null && config.OpenVpnRegistrationSha256 is null
            ? provisionedProtocols : []);

    private NativeBackendReply ProtocolStatus()
    {
        var status = Status();
        return status with { ProtocolSelection = new(ledger.Protocols?.Revision ?? 1, provisionedProtocols,
            EnabledProtocols(), status.Success && entries.IsEmpty && !ledger.Failed, config.ServerMachineId, config.Organization, config.Hub) };
    }

    private NativeBackendReply SetProtocols(NativeBackendRequest request)
    {
        var status = ProtocolStatus();
        if (!status.Success) return status;
        if (!status.ProtocolSelection!.CanChange) return new(false, "native-protocols-in-use");
        if (status.ProtocolSelection.Revision != request.ExpectedProtocolRevision) return new(false, "native-protocols-changed");
        var requested = request.EnabledProtocols!;
        if (requested.Any(protocol => !provisionedProtocols.Contains(protocol, StringComparer.Ordinal)))
            return new(false, "native-protocol-not-provisioned");
        if (!requested.ToHashSet(StringComparer.Ordinal).SetEquals(EnabledProtocols()))
            ledger.SaveProtocols(status.ProtocolSelection.Revision, requested.Order(StringComparer.Ordinal).ToArray());
        return ProtocolStatus();
    }

    private static NativeBackendRequest Freeze(NativeBackendRequest r) => r with {
        Context = r.Context is null ? null : r.Context with { AllowedPrefixes = (string[])r.Context.AllowedPrefixes.Clone(), DnsServers = (string[])r.Context.DnsServers.Clone() },
        EnabledProtocols = r.EnabledProtocols is null ? null : (string[])r.EnabledProtocols.Clone(),
    };
    private static void ValidateRequest(NativeBackendRequest r)
    {
        if (r.RequestId == Guid.Empty || r.Operation is not ("status" or "open" or "confirm" or "renew" or "close" or "prepare-shutdown" or "protocols" or "set-protocols")) throw new InvalidDataException("Requête Host invalide.");
        if (r.Operation == "set-protocols" ? r.ExpectedProtocolRevision is not (> 0) || !HostLedger.ValidProtocols(r.EnabledProtocols)
            : r.ExpectedProtocolRevision is not null || r.EnabledProtocols is not null) throw new InvalidDataException("Paramètres de protocoles inattendus.");
        if (r.Operation is "status" or "prepare-shutdown" or "protocols" or "set-protocols") { if (r.LeaseId != Guid.Empty || r.Context is not null || r.ClientIp is not null || r.LocalIp is not null) throw new InvalidDataException("Paramètres de contrôle inattendus."); return; }
        if (r.LeaseId == Guid.Empty || r.Context is not null && r.Context.LeaseId != r.LeaseId) throw new InvalidDataException("Bail hors contexte.");
        if (r.Operation is "open" or "confirm" or "renew" && r.Context is null) throw new InvalidDataException("Contexte absent.");
        if (r.Operation is "confirm" or "renew") { _ = ManagedNativeContract.Address(r.ClientIp ?? ""); _ = ManagedNativeContract.Address(r.LocalIp ?? ""); }
        else if (r.ClientIp is not null || r.LocalIp is not null) throw new InvalidDataException("Adresses inattendues.");
    }
    private static byte[] Encode(NativeBackendReply value) { var bytes = JsonSerializer.SerializeToUtf8Bytes(value, ManagedNativeContract.Json); if (bytes.Length > NativeHostFrames.MaximumLength) throw new InvalidDataException("Réponse hors limites."); return bytes; }
    public async ValueTask DisposeAsync()
    {
        quiescing = true;
        var errors=new List<Exception>();
        foreach (var entry in entries.Values) { entry.Closing = true; try{CloseAdmission(entry);}catch(Exception error){errors.Add(error);} }
        stop.Cancel();try{await monitor;}catch(Exception error){errors.Add(error);}
        await gate.WaitAsync();
        try
        {
            try{await PrepareShutdownAsync(CancellationToken.None);}catch(Exception error){errors.Add(error);}
            try{await transport.DisposeAsync();}catch(Exception error){errors.Add(error);}
            try{admission.Dispose();}catch(Exception error){errors.Add(error);}
        }
        finally { gate.Release(); stop.Dispose(); }
        if(errors.Count!=0)throw new AggregateException(errors);
    }
    private sealed class Entry(NativeBackendContext context, TimeProvider clock)
    {
        internal volatile NativeBackendContext Context = context;
        internal volatile NativeBackendContext? Pending;
        internal volatile NativeHostCryptoBinding? Proof;
        internal object? Holder;
        internal NativeBackendStage? Stage;
        internal string? OpenVpnStageSecretSha256;
        internal long Started = clock.GetTimestamp(), ProofAt, BootstrapAt;
        internal TimeSpan Duration = context.ExpiresAt - clock.GetUtcNow();
        internal volatile bool Active, Closing;
        internal IDisposable? Bootstrap, Permit;
        internal void Refresh(NativeBackendContext c, TimeProvider clock) { Context = c; Started = clock.GetTimestamp(); Duration = c.ExpiresAt - clock.GetUtcNow(); }
    }
}



