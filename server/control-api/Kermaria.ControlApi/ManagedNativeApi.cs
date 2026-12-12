using System.Net;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.NetworkAccess;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;

internal sealed class ManagedNativeApi : IDisposable
{
    internal const string CapabilitiesPath = "/api/v1/client/native-capabilities";
    internal const string UserPath = "/api/v1/client/native-user-authorization";
    private readonly ManagedNativeApiSettings settings;
    private readonly ManagedNativeApiConfiguration config;
    private readonly ManagedNativePipeClient broker;
    private readonly bool commercialHost;
    private readonly string path;
    private readonly FileStream fileLock;
    private readonly SemaphoreSlim gate = new(1, 1);
    private byte[] hash;
    private Journal state;
    private bool disposed;
    private sealed record Entry(ManagedNativeStage Stage, ManagedNativeEnvelope Envelope, string RequestHash,
        ManagedNativeEnvelope? Active, string State, string TransportClientIp);
    private sealed record Journal(int Format, Dictionary<string, long> Users, Dictionary<Guid, Entry> Entries);

    internal ManagedNativeApi(ManagedNativeApiSettings settings, string organization, string? expectedHub = null,
        Func<Microsoft.Win32.SafeHandles.SafePipeHandle, bool>? authorizeGateway = null)
    {
        this.settings = settings; settings.Validate();
        UpdateStorageProtection.CheckDirectory(settings.RootPath);
        string configuration = Path.Combine(settings.RootPath, "api-config.json"); UpdateStorageProtection.CheckFile(configuration);
        config = ManagedNativeContract.Read<ManagedNativeApiConfiguration>(File.ReadAllBytes(configuration));
        if (config.Schema != "kermaria-managed-native-api-v1" || config.Mode != ManagedNativeContract.Mode || config.Organization != organization ||
            (expectedHub is not null && config.Hub != expectedHub) ||
            !ManagedNativeContract.Id(config.Hub) || config.Clients is not { Length: > 0 and <= 256 } ||
            config.Clients.Any(c => c is null || !ManagedNativeContract.Id(c.ClientId) || !ManagedNativeContract.Id(c.BaseProfileId) || c.MachineId == Guid.Empty) ||
            config.Clients.Select(c => c.ClientId).Distinct(StringComparer.Ordinal).Count() != config.Clients.Length)
            throw new InvalidDataException("Configuration des clients natifs invalide");
        _ = ManagedNativeContract.Address(config.PhysicalAddress);
        commercialHost = authorizeGateway is not null;
        broker = new ManagedNativePipeClient(settings.PipeName, authorizeGateway);
        path = Path.Combine(settings.RootPath, "api-state.v1.json");
        string lockPath = Path.Combine(settings.RootPath, "api-state.lock"); bool prior = File.Exists(lockPath);
        if (prior) UpdateStorageProtection.CheckFile(lockPath);
        fileLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try
        {
            if (!File.Exists(path))
            {
                if (prior) throw new InvalidDataException("Etat natif perdu ; restauration implicite interdite");
                using var created = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                JsonSerializer.Serialize(created, new Journal(1, [], []), ManagedNativeContract.Json); created.Flush(true);
            }
            UpdateStorageProtection.CheckFile(path); byte[] bytes = File.ReadAllBytes(path);
            state = ManagedNativeContract.Read<Journal>(bytes);
            if (state.Format != 1 || state.Users.Count > 4096 || state.Entries.Count > 4096) throw new InvalidDataException("Journal natif invalide");
            hash = SHA256.HashData(bytes);
        }
        catch { fileLock.Dispose(); throw; }
    }

    private ManagedNativeClientRegistration Registration(ManagedNativeStageRequest request)
    {
        var registration = config.Clients.SingleOrDefault(c => c.ClientId == request.ClientId) ?? throw new MachineAuthorizationDeniedException();
        if (!ManagedNativeContract.Protocol(request.Protocol) || request.MachineId != registration.MachineId || request.RequestId == Guid.Empty ||
            request.LeaseId == Guid.Empty || request.ProfileId != ManagedNativeContract.ProfileId(registration.BaseProfileId, request.Protocol) ||
            request.DnsServers is null || request.DnsServers.Length > 8 || request.DnsServers.Distinct(StringComparer.Ordinal).Count() != request.DnsServers.Length)
            throw new MachineAuthorizationDeniedException();
        return registration;
    }
    private static void Dns(NativeWindowsAccess rights, IEnumerable<string> dns)
    {
        foreach (string address in dns)
            if (!rights.AllowedPrefixes.Select(NetworkGrantVerifier.Prefix).Any(n => n.Contains(ManagedNativeContract.Address(address))))
                throw new MachineAuthorizationDeniedException();
    }
    private string Origin => "https://" + settings.ServerName + ":" + settings.Port + "/";
    internal Task<NativeBackendReply> AdminStatus(CancellationToken stop) => broker.Call(new("status", Guid.NewGuid(), Guid.Empty), stop);
    private static Principal Actor(string sid, string organization) => new(sid, "client", organization);

    internal async Task HandleUser(HttpContext context, NetworkGrantAuthority? authority, Func<Principal?, string, string, string, string, bool> audit, string correlation, TimeProvider clock)
    {
        if (authority is null || !context.Request.IsHttps || context.Request.Headers["X-KVPN-Client"] != "1" ||
            context.Request.Headers.ContainsKey("Origin") || context.Request.Headers.ContainsKey("Cookie")) { context.Response.StatusCode = 403; return; }
        var authentication = await context.AuthenticateAsync(NegotiateDefaults.AuthenticationScheme);
        if (!authentication.Succeeded || authentication.Principal?.Identity?.IsAuthenticated != true)
        { await context.ChallengeAsync(NegotiateDefaults.AuthenticationScheme); return; }
        if (!OperatingSystem.IsWindows() || authentication.Principal.Identity is not WindowsIdentity identity || identity.User is null ||
            !NativeWindowsAuthorization.IsKerberos(identity.IsAuthenticated, identity.IsSystem, identity.AuthenticationType))
        { context.Response.StatusCode = 403; return; }
        var actor = Actor(identity.User.Value, config.Organization); var now = clock.GetUtcNow();
        try
        {
            if (!audit(actor, "native.user.kerberos", "", "intent", correlation)) { context.Response.StatusCode = 503; return; }
            if (context.Request.Path == CapabilitiesPath && HttpMethods.IsGet(context.Request.Method))
            {
                if (context.Request.Query.Count != 1 || context.Request.Query["clientId"].Count != 1) throw new InvalidDataException();
                string client = context.Request.Query["clientId"].ToString();
                var registration = config.Clients.SingleOrDefault(c => c.ClientId == client) ?? throw new MachineAuthorizationDeniedException();
                var health = await broker.Call(new(commercialHost ? "protocols" : "status", Guid.NewGuid(), Guid.Empty), context.RequestAborted);
                var protocols = commercialHost ? (health.ProtocolSelection?.Enabled ?? []) : ["ikev2", "l2tp_ipsec", "wireguard"];
                var access = authority.ResolveNativeUser(identity, client, protocols is ["openvpn"] ? "openvpn" : "wireguard", now);
                if (access.Hub != config.Hub) throw new MachineAuthorizationDeniedException();
                var capabilities = new ManagedNativeCapabilities(ManagedNativeContract.CapabilitiesSchema, ManagedNativeContract.Mode,
                    config.Organization, client, registration.MachineId, identity.User.Value, access.ClientCertificateSha256, access.Hub,
                    Origin, protocols, health.Success && health.State == "ready" && protocols.Length != 0, health.State, now.AddSeconds(-5), now.AddSeconds(55));
                if (!audit(actor, "native.user.kerberos", client, "capabilities", correlation)) { context.Response.StatusCode = 503; return; }
                context.Response.Headers["X-KVPN-Authentication"] = "Kerberos";
                await context.Response.WriteAsJsonAsync(authority.SignNative(capabilities, now), ManagedNativeContract.Json, context.RequestAborted); return;
            }
            if (context.Request.Path != UserPath || !HttpMethods.IsPost(context.Request.Method) || context.Request.Query.Count != 0)
            { context.Response.StatusCode = 400; return; }
            var request = await Read<ManagedNativeStageRequest>(context); Registration(request);
            if (request.Protocol == "openvpn")
            {
                if (!commercialHost) throw new MachineAuthorizationDeniedException();
                var gateway = await broker.Call(new("protocols", Guid.NewGuid(), Guid.Empty), context.RequestAborted);
                if (!gateway.Success || gateway.State != "ready" ||
                    gateway.ProtocolSelection is not { Provisioned: ["openvpn"], Enabled: ["openvpn"] })
                    throw new MachineAuthorizationDeniedException();
            }
            var issued = authority.SequenceNativeUser(identity, request.ClientId, request.Protocol, now);
            if (issued.Access.Hub != config.Hub) throw new MachineAuthorizationDeniedException(); Dns(issued.Access, request.DnsServers);
            var user = new ManagedNativeUserAuthorization(ManagedNativeContract.UserAuthorizationSchema, ManagedNativeContract.Mode,
                config.Organization, request.ClientId, request.ProfileId, request.MachineId, identity.User.Value, issued.Access.ClientCertificateSha256,
                issued.Access.Hub, request.Protocol, ManagedNativeContract.RequestDigest(request), request.LeaseId,
                issued.Access.PolicyRevision, issued.Sequence, now.AddSeconds(-5), now.AddSeconds(55));
            ManagedNativeContract.Validate(user, now);
            if (!audit(actor, "native.user.kerberos", request.ClientId, "authorized_pending_machine", correlation)) { context.Response.StatusCode = 503; return; }
            context.Response.Headers["X-KVPN-Authentication"] = "Kerberos";
            await context.Response.WriteAsJsonAsync(authority.SignNative(user, now), ManagedNativeContract.Json, context.RequestAborted);
        }
        catch (MachineAuthorizationDeniedException) { context.Response.StatusCode = 403; }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException or JsonException or ArgumentException or HttpRequestException or TimeoutException)
        { audit(actor, "native.user.kerberos", "", "unavailable_" + error.GetType().Name, correlation); context.Response.StatusCode = 503; }
    }

    internal async Task HandleMachine(HttpContext context, NetworkGrantAuthority? authority, Func<Principal?, string, string, string, string, bool> audit, string correlation, TimeProvider clock)
    {
        if (authority is null || !HttpMethods.IsPost(context.Request.Method) || context.Request.Query.Count != 0 ||
            context.Request.Headers.ContainsKey("Authorization") || context.Request.Headers.ContainsKey("Origin") || context.Request.Headers.ContainsKey("Cookie"))
        { context.Response.StatusCode = 403; return; }
        var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
        if (certificate is null) { context.Response.StatusCode = 403; return; }
        string pin = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        await gate.WaitAsync(context.RequestAborted);
        Guid? changedDataLease = null;
        try
        {
            CheckState(); var now = clock.GetUtcNow(); string key = authority.NativePublicKey(now);
            string operation = context.Request.Path.Value ?? "";
            if (operation == "/native/v1/stage")
            {
                var input = await Read<ManagedNativeOpenRequest>(context); var request = input.Request; Registration(request);
                if (request.LeaseId is not null) throw new InvalidDataException();
                var user = VerifyUser(authority, input.UserAuthorization, request, pin, key, now);
                var rights = authority.ResolveNativeAssertion(user, pin, now); Scope(user, rights); Dns(rights, request.DnsServers);
                string requestHash = ManagedNativeContract.RequestDigest(request);
                bool exists = state.Entries.TryGetValue(request.RequestId, out var prior);
                if (exists && (prior!.RequestHash != requestHash || prior.Stage.SubjectSid != user.SubjectSid || prior.State != "staged")) throw new MachineAuthorizationDeniedException();
                UseUser(user, requestHash, exists); Persist();
                DateTimeOffset expiry = exists ? prior!.Stage.ExpiresAt : now.AddSeconds(115);
                string transport = exists ? prior!.TransportClientIp : Address(context.Connection.RemoteIpAddress);
                var ctx = Context(user, rights, expiry, transport) with { LeaseId = request.RequestId, DnsServers = request.DnsServers };
                var result = await broker.Call(new("open", request.RequestId, request.RequestId, ctx), context.RequestAborted);
                if (!result.Success || result.Stage is not { } material) throw new IOException("Fournisseur natif indisponible: " + result.State);
                try
                {
                    var stage = new ManagedNativeStage(ManagedNativeContract.StageSchema, ManagedNativeContract.Mode, request.RequestId,
                        config.Organization, request.ClientId, request.ProfileId, request.MachineId, user.SubjectSid, pin, config.Hub, request.Protocol,
                        rights.PolicyRevision, user.Sequence, Origin, settings.ServerName, config.PhysicalAddress, material.EndpointPort,
                        material.PeerIp, material.ClientPool, material.AssignedClientIp, material.ServerCertificateThumbprint,
                        rights.AllowedPrefixes, request.DnsServers, material.UserName, material.Domain, material.WireGuardPeerPublicKey,
                        Convert.ToHexString(SHA256.HashData(material.SecretMaterial)), exists ? prior!.Stage.NotBefore : now.AddSeconds(-5), expiry)
                        { OpenVpnServerCertificateSha256 = material.OpenVpnServerCertificateSha256 };
                    if (stage.Protocol == "openvpn")
                        ManagedNativeContract.ValidateOpenVpnStageCandidate(stage, now);
                    else ManagedNativeContract.Validate(stage, now);
                    var envelope = exists ? prior!.Envelope : authority.SignNative(stage, now);
                    if (exists) stage = prior!.Stage;
                    var actor = Actor(user.SubjectSid, config.Organization);
                    if (!audit(actor, "native.machine.stage", request.ClientId, "created_waiting_confirmation", correlation)) throw new IOException("Audit natif indisponible");
                    state.Entries[request.RequestId] = new(stage, envelope, requestHash, null, "staged", transport); Persist();
                    await context.Response.WriteAsJsonAsync(new ManagedNativeStageReply(envelope, material.SecretMaterial), ManagedNativeContract.Json, context.RequestAborted);
                }
                finally { CryptographicOperations.ZeroMemory(material.SecretMaterial); }
                return;
            }
            if (operation == "/native/v1/confirm")
            {
                var input = await Read<ManagedNativeConfirmRequest>(context);
                var stage = ManagedNativeContract.Verify<ManagedNativeStage>(input.Stage, key);
                if (stage.Protocol == "openvpn")
                    ManagedNativeContract.ValidateOpenVpnStageCandidate(stage, now);
                else ManagedNativeContract.Validate(stage, now);
                var entry = Owned(input.LeaseId, pin);
                string remote = Address(context.Connection.RemoteIpAddress), local = Address(context.Connection.LocalIpAddress);
                if (stage.LeaseId != input.LeaseId || ManagedNativeContract.Digest(input.Stage) != ManagedNativeContract.Digest(entry.Envelope) ||
                    remote != input.ClientIp || local != entry.Stage.PeerIp || !NetworkGrantVerifier.Prefix(entry.Stage.ClientPool).Contains(IPAddress.Parse(remote)))
                    throw new MachineAuthorizationDeniedException();
                var rights = BoundRights(authority, entry.Stage, pin, now); ExactPolicy(entry.Stage, rights);
                changedDataLease = input.LeaseId;
                var result = await broker.Call(new("confirm", Guid.NewGuid(), input.LeaseId, Context(entry.Stage, rights, now.AddSeconds(60)) with { TransportClientIp = entry.TransportClientIp }, remote, local), context.RequestAborted);
                if (!result.Success || result.ClientIp != remote || result.PeerIp != local || result.InterfaceLuid is null or 0)
                    throw new IOException("Confirmation crypto native non prouvee");
                var lease = Lease(entry.Stage, entry.Envelope, remote, rights, entry.Stage.Sequence, now);
                var signed = authority.SignNative(lease, now);
                if (!audit(Actor(stage.SubjectSid, config.Organization), "native.machine.confirm", stage.ClientId, "active", correlation))
                { await broker.Call(new("close", Guid.NewGuid(), input.LeaseId), CancellationToken.None); throw new IOException("Audit natif indisponible"); }
                state.Entries[input.LeaseId] = entry with { Active = signed, State = "active" }; Persist();
                await context.Response.WriteAsJsonAsync(signed, ManagedNativeContract.Json, context.RequestAborted); changedDataLease = null; return;
            }
            if (operation is not ("/native/v1/renew" or "/native/v1/close")) { context.Response.StatusCode = 404; return; }
            var leaseRequest = await Read<ManagedNativeLeaseRequest>(context); var current = Owned(leaseRequest.LeaseId, pin);
            if (operation == "/native/v1/close")
            {
                // Both a stage and an active lease can close a reservation. Expiry
                // is deliberately not required to remove, never expand, permissions.
                using var document = JsonDocument.Parse(Convert.FromBase64String(leaseRequest.Lease.Payload));
                string schema = document.RootElement.GetProperty("schema").GetString() ?? "";
                Guid id; string cert;
                if (schema == ManagedNativeContract.StageSchema) { var token = ManagedNativeContract.Verify<ManagedNativeStage>(leaseRequest.Lease, key); id = token.LeaseId; cert = token.ClientCertificateSha256; }
                else { var token = ManagedNativeContract.Verify<ManagedNativeLease>(leaseRequest.Lease, key); id = token.LeaseId; cert = token.ClientCertificateSha256; }
                if (id != leaseRequest.LeaseId || !cert.Equals(pin, StringComparison.OrdinalIgnoreCase)) throw new MachineAuthorizationDeniedException();
                var closed = await broker.Call(new("close", Guid.NewGuid(), id), context.RequestAborted);
                if (!closed.Success) throw new IOException("Fermeture native non confirmee");
                state.Entries[id] = current with { State = "closed", Active = null }; Persist();
                audit(Actor(current.Stage.SubjectSid, config.Organization), "native.machine.close", current.Stage.ClientId, "closed", correlation);
                await context.Response.WriteAsJsonAsync(new { closed = true }, context.RequestAborted); return;
            }
            if (current.State != "active" || leaseRequest.UserRequest is not { } renewal || leaseRequest.UserAuthorization is not { } authorization)
                throw new MachineAuthorizationDeniedException();
            Registration(renewal);
            var active = ManagedNativeContract.Verify<ManagedNativeLease>(leaseRequest.Lease, key); ManagedNativeContract.Validate(active, now);
            if (active.LeaseId == current.Stage.LeaseId && active.SubjectSid == current.Stage.SubjectSid &&
                active.ClientCertificateSha256.Equals(pin, StringComparison.OrdinalIgnoreCase)) changedDataLease = active.LeaseId;
            var userRenewal = VerifyUser(authority, authorization, renewal, pin, key, now);
            if (active.LeaseId != leaseRequest.LeaseId || renewal.LeaseId != active.LeaseId ||
                active.StageSha256 != ManagedNativeContract.Digest(current.Envelope) || userRenewal.SubjectSid != current.Stage.SubjectSid ||
                renewal.ProfileId != current.Stage.ProfileId || renewal.Protocol != current.Stage.Protocol || renewal.MachineId != current.Stage.MachineId)
                throw new MachineAuthorizationDeniedException();
            var accessRenewal = authority.ResolveNativeAssertion(userRenewal, pin, now); Scope(userRenewal, accessRenewal); ExactPolicy(current.Stage, accessRenewal);
            if (!renewal.DnsServers.SequenceEqual(current.Stage.DnsServers)) throw new MachineAuthorizationDeniedException();
            UseUser(userRenewal, ManagedNativeContract.RequestDigest(renewal), false); Persist();
            var refreshed = await broker.Call(new("renew", renewal.RequestId, active.LeaseId, Context(current.Stage, accessRenewal, now.AddSeconds(60)) with { TransportClientIp = current.TransportClientIp }, active.ClientIp, active.PeerIp), context.RequestAborted);
            if (!refreshed.Success) throw new IOException("Renouvellement natif non applique");
            var next = Lease(current.Stage, current.Envelope, active.ClientIp, accessRenewal, userRenewal.Sequence, now);
            var nextEnvelope = authority.SignNative(next, now);
            if (!audit(Actor(current.Stage.SubjectSid, config.Organization), "native.machine.renew", current.Stage.ClientId, "renewed", correlation))
            { await broker.Call(new("close", Guid.NewGuid(), active.LeaseId), CancellationToken.None); throw new IOException("Audit natif indisponible"); }
            state.Entries[active.LeaseId] = current with { Active = nextEnvelope }; Persist();
            await context.Response.WriteAsJsonAsync(nextEnvelope, ManagedNativeContract.Json, context.RequestAborted); changedDataLease = null;
        }
        catch (MachineAuthorizationDeniedException) { context.Response.StatusCode = 403; }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException or JsonException or ArgumentException or HttpRequestException or TimeoutException)
        { audit(null, "native.machine", "", "unavailable_" + error.GetType().Name, correlation); context.Response.StatusCode = 503; }
        finally
        {
            if (changedDataLease is { } lease)
                try { await broker.Call(new("close", Guid.NewGuid(), lease), CancellationToken.None); }
                catch (Exception error) when (error is IOException or OperationCanceledException or TimeoutException)
                { audit(null, "native.machine.cleanup", "", "backend_deadline_required", correlation); }
            gate.Release();
        }
    }

    private ManagedNativeUserAuthorization VerifyUser(NetworkGrantAuthority authority, ManagedNativeEnvelope envelope, ManagedNativeStageRequest request, string pin, string key, DateTimeOffset now)
    {
        var user = ManagedNativeContract.Verify<ManagedNativeUserAuthorization>(envelope, key); ManagedNativeContract.Validate(user, now);
        if (user.ClientId != request.ClientId || user.ProfileId != request.ProfileId || user.Protocol != request.Protocol || user.MachineId != request.MachineId ||
            user.LeaseId != request.LeaseId || user.RequestSha256 != ManagedNativeContract.RequestDigest(request) ||
            !user.ClientCertificateSha256.Equals(pin, StringComparison.OrdinalIgnoreCase) || user.Organization != config.Organization || user.Hub != config.Hub)
            throw new MachineAuthorizationDeniedException();
        return user;
    }
    private void Scope(ManagedNativeUserAuthorization user, NativeWindowsAccess rights)
    {
        if (rights.Organization != config.Organization || rights.Hub != config.Hub || rights.PolicyRevision != user.PolicyRevision || rights.SubjectSid != user.SubjectSid)
            throw new MachineAuthorizationDeniedException();
    }
    private static void ExactPolicy(ManagedNativeStage stage, NativeWindowsAccess rights)
    { if (rights.Hub != stage.Hub || rights.SubjectSid != stage.SubjectSid || rights.PolicyRevision != stage.PolicyRevision || !rights.AllowedPrefixes.SequenceEqual(stage.AllowedPrefixes)) throw new MachineAuthorizationDeniedException(); }
    private NativeWindowsAccess BoundRights(NetworkGrantAuthority authority, ManagedNativeStage s, string pin, DateTimeOffset now)
        => authority.ResolveNativeAssertion(new(ManagedNativeContract.UserAuthorizationSchema, ManagedNativeContract.Mode, s.Organization, s.ClientId,
            s.ProfileId, s.MachineId, s.SubjectSid, s.ClientCertificateSha256, s.Hub, s.Protocol, new string('0', 64), s.LeaseId, s.PolicyRevision, s.Sequence, s.NotBefore, s.ExpiresAt), pin, now);
    private Entry Owned(Guid id, string pin)
    {
        if (!state.Entries.TryGetValue(id, out var entry) || entry.State == "closed" || !entry.Stage.ClientCertificateSha256.Equals(pin, StringComparison.OrdinalIgnoreCase))
            throw new MachineAuthorizationDeniedException();
        return entry;
    }
    private void UseUser(ManagedNativeUserAuthorization user, string requestHash, bool replay)
    {
        string key = user.ClientId + "/" + user.ProfileId;
        if (state.Users.TryGetValue(key, out long prior) && user.Sequence <= prior && !replay) throw new MachineAuthorizationDeniedException();
        state.Users[key] = Math.Max(prior, user.Sequence);
    }
    private static NativeBackendContext Context(ManagedNativeUserAuthorization u, NativeWindowsAccess a, DateTimeOffset expiry, string transport)
        => new(u.LeaseId ?? Guid.Empty, u.Organization, u.ClientId, u.Hub, u.Protocol, u.MachineId, u.SubjectSid,
            u.ClientCertificateSha256, a.PolicyRevision, a.AllowedPrefixes, [], expiry, transport);
    private static NativeBackendContext Context(ManagedNativeStage s, NativeWindowsAccess a, DateTimeOffset expiry)
        => new(s.LeaseId, s.Organization, s.ClientId, s.Hub, s.Protocol, s.MachineId, s.SubjectSid, s.ClientCertificateSha256,
            a.PolicyRevision, a.AllowedPrefixes, s.DnsServers, expiry, "");
    private static ManagedNativeLease Lease(ManagedNativeStage s, ManagedNativeEnvelope envelope, string ip, NativeWindowsAccess rights, long sequence, DateTimeOffset now)
    {
        var value = new ManagedNativeLease(ManagedNativeContract.LeaseSchema, ManagedNativeContract.Mode, s.LeaseId, s.Organization, s.ClientId,
            s.ProfileId, s.MachineId, s.SubjectSid, s.ClientCertificateSha256, s.Hub, s.Protocol, ManagedNativeContract.Digest(envelope), ip,
            s.PeerIp, rights.PolicyRevision, sequence, rights.AllowedPrefixes, s.DnsServers, now.AddSeconds(-5), now.AddSeconds(55));
        ManagedNativeContract.Validate(value, now); return value;
    }
    private void CheckState()
    {
        ObjectDisposedException.ThrowIf(disposed, this); UpdateStorageProtection.CheckFile(path);
        if (!CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(File.ReadAllBytes(path)))) throw new InvalidDataException("Journal natif modifie");
    }
    private void Persist()
    {
        CheckState();
        if (state.Users.Count > 4096 || state.Entries.Count > 4096) throw new InvalidDataException("Quota natif atteint");
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(state, ManagedNativeContract.Json);
        using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { output.Write(bytes); output.Flush(true); }
        UpdateStorageProtection.CheckFile(temporary); File.Replace(temporary, path, null); hash = SHA256.HashData(bytes);
    }
    private static string Address(IPAddress? address)
    { if (address?.IsIPv4MappedToIPv6 == true) address = address.MapToIPv4(); return address is null ? throw new MachineAuthorizationDeniedException() : ManagedNativeContract.Address(address.ToString()).ToString(); }
    private static async Task<T> Read<T>(HttpContext context)
    {
        if (!context.Request.HasJsonContentType() || context.Request.ContentLength > 131072) throw new InvalidDataException("Requete native invalide");
        using var body = new MemoryStream(); byte[] buffer = new byte[8192]; int count;
        while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0) { if (body.Length + count > 131072) throw new InvalidDataException("Requete native trop grande"); body.Write(buffer, 0, count); }
        return ManagedNativeContract.Read<T>(body.ToArray());
    }
    public void Dispose() { disposed = true; fileLock.Dispose(); gate.Dispose(); }
}
