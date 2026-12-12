using System.Diagnostics;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Principal;
using Kermaria.NetworkAccess;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;

namespace Kermaria.Agent;

internal static class ManagedNativeSession
{
    internal static async Task RunAsync(ManagedNativeTemplate template, WindowsIdentity identity, Action<bool> ready,
        CancellationToken stop, Action<string?>? transportStatus,
        Action<Kermaria.ServiceProtocol.VpnSessionObservation>? observe = null, ManagedOpenVpnClientPlan? openVpn = null)
    {
        bool openVpnCandidate = template.Protocol == "openvpn";
        if (openVpnCandidate != (openVpn is not null))
            throw new AuthenticationException("Fournisseur Community géré non préparé.");
        if (File.Exists(Path.Combine(L3ActiveProfiles.DirectoryPath, "managed-native-" + template.Id + ".quarantine")))
            throw new InvalidDataException("Session native en quarantaine ; inspection du nettoyage requise");
        if (L3ActiveSession.RequirePolicyService) await InstalledPolicy.Require(template.Base, stop);
        using var control = new ManagedNativeControlClient(template, identity);
        Uri origin = await control.CapabilitiesAsync(stop, openVpnCandidate);
        var replay = new ManagedNativeReplay(template.Id, origin.AbsoluteUri);
        var request = control.Request();
        var user = await control.AuthorizeAsync(request, stop);
        replay.Accept("user", user.Value.PolicyRevision, user.Value.Sequence);
        var reply = await control.StageAsync(new(request, user.Envelope), stop);
        ManagedNativeStage stage;
        try
        {
            if (template.Protocol == "sstp")
            {
                stage = ManagedNativeSstpTrust.VerifyStage(reply.Stage, user.Envelope, reply.SecretMaterial, request,
                    template, control.Settings, control.Machine, control.Subject, origin);
                await ManagedNativeSstpTrust.CloseVerifiedAsync(
                    () => replay.Accept("stage", stage.PolicyRevision, stage.Sequence),
                    token => control.CloseAsync(new(stage.LeaseId, reply.Stage), token));
                // This slice cannot produce EAP identity, exclusive ownership, or native SSTP evidence.
                // Stop before endpoint routes, PBK, native dial, confirmation, or publication.
                throw new AuthenticationException("Fournisseur SSTP et preuve native indisponibles");
            }
            if (openVpnCandidate)
                stage = ManagedNativeOpenVpnTrust.VerifyStage(reply.Stage, user.Envelope, reply.SecretMaterial,
                    request, template, control.Settings, control.Machine, control.Subject, origin);
            else
            {
                stage = ManagedNativeContract.Verify<ManagedNativeStage>(reply.Stage, control.Settings.PublicKey);
                ManagedNativeTrust.Stage(stage, reply.SecretMaterial, template, control.Settings, control.Machine, control.Subject, user.Value, origin);
            }
            if (stage.EndpointIp != template.Base.TransportRemoteIp) throw new AuthenticationException("Endpoint natif différent du serveur configuré");
            replay.Accept("stage", stage.PolicyRevision, stage.Sequence);
        }
        catch { CryptographicOperations.ZeroMemory(reply.SecretMaterial); throw; }
        var authorization = new ManagedNativeDeadline(stage.ExpiresAt);
        INativeSession? session = null; OwnEndpointRouteLease? underlay = null; ManagedNativeDns? dns = null;
        ManagedNativeRasRoutes? routes = null; ManagedNativeEnvelope? leaseEnvelope = null;
        ManagedNativeLease? lease = null; ManagedNativeInterface? iface = null;
        var cleanupErrors = new List<Exception>();
        try
        {
            // Acquired before any LAN routes so even an AllowedPrefix containing
            // the server's physical subnet cannot recurse the VPN transport.
            underlay = new OwnEndpointRouteLease(IPAddress.Parse(stage.EndpointIp), authorization.Check);
            if (template.Protocol == "wireguard")
            {
                session = await WindowsWireGuardManagedEngine.StartWithManagedNetworkAsync(new WireGuardManagedConfiguration
                {
                    LibraryPath = Path.Combine(AppContext.BaseDirectory, "wireguard.dll"),
                    LibrarySha256 = Convert.FromHexString("B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3"),
                    PrivateKey = reply.SecretMaterial, PeerPublicKey = Convert.FromBase64String(stage.WireGuardPeerPublicKey!),
                    Endpoint = new IPEndPoint(IPAddress.Parse(stage.EndpointIp), stage.EndpointPort),
                    LocalAddress = IPAddress.Parse(stage.AssignedClientIp!), LocalPrefixLength = 32,
                    AllowedIps = stage.AllowedPrefixes.Append(stage.PeerIp + "/32").Distinct(StringComparer.Ordinal)
                        .Select(s => { var n = IPNetwork.Parse(s); return new WireGuardAllowedIp(n.BaseAddress, (byte)n.PrefixLength); }).ToArray(),
                    PersistentKeepaliveSeconds = 25
                    // DNS belongs to the separately owned ephemeral-interface lease.
                }, authorization, stop);
            }

            else if (openVpn is not null)
                session = await ManagedOpenVpnClientRuntime.StartAsync(stage, reply.SecretMaterial, openVpn, authorization, stop);
            else session = await ManagedNativeRas.StartAsync(stage, reply.SecretMaterial, authorization, stop);
            CryptographicOperations.ZeroMemory(reply.SecretMaterial);
            NativeObservation observation;
            while (true)
            {
                stop.ThrowIfCancellationRequested(); authorization.Check(); underlay.Check();
                observation = await session.ObserveAsync(stop);
                ActiveSessionEvidence.RequireNative(observation, template.Protocol);
                if (observation.Protocol != template.Protocol || observation.InterfaceIndex == 0 || observation.LocalAddress is null)
                    throw new AuthenticationException("Observation native non liée au protocole");
                var local = ManagedNativeContract.Address(observation.LocalAddress);
                if (!IPNetwork.Parse(stage.ClientPool).Contains(local) || local.ToString() == stage.PeerIp ||
                    stage.AssignedClientIp is not null && local.ToString() != stage.AssignedClientIp)
                    throw new AuthenticationException("Adresse native hors affectation signée");
                if (iface is null)
                {
                    for (int attempt = 0; ; attempt++)
                    {
                        authorization.Check();
                        try
                        {
                            iface = session is ManagedOpenVpnClientRuntime community
                                ? community.CaptureInterface()
                                : ManagedNativeInterface.Capture(observation.InterfaceIndex, local);
                            break;
                        }
                        catch (InvalidDataException) when (attempt < 29) { await Task.Delay(100, stop); }
                    }
                    if (template.Protocol != "wireguard") routes = new ManagedNativeRasRoutes(iface, stage.AllowedPrefixes, IPAddress.Parse(stage.PeerIp), authorization.Check);
                }
                iface.Check();
                // WFP bootstrap permits only the configured mTLS port. Requiring ICMP here
                // deadlocks admission. Confirm itself generates encrypted traffic,
                // including the initial WireGuard handshake, on the owned interface.
                break;
            }
            observation = await ManagedNativeBootstrap.ConfirmAsync(async () =>
            {
                leaseEnvelope = await control.ConfirmAsync(new(stage.LeaseId, iface.Local.ToString(), reply.Stage), stage.PeerIp, iface.Index, stop);
                lease = ManagedNativeContract.Verify<ManagedNativeLease>(leaseEnvelope, control.Settings.PublicKey);
                ManagedNativeTrust.Lease(lease, stage, reply.Stage, iface.Local.ToString());
                replay.Accept("lease", lease.PolicyRevision, lease.Sequence);
                if (session is ManagedOpenVpnClientRuntime community)
                    await community.SetLeaseDeadlineAsync(lease, stop);
                authorization.Set(lease.ExpiresAt); authorization.Check(); iface.Check(); routes?.Check(); underlay.Check();
            }, () => session.ObserveAsync(stop), template.Protocol, iface.Index, iface.Local.ToString());
            // Keep the bootstrap mTLS/CRL exchange on the existing resolver path.
            // The signed DNS configuration is applied only after admission is active.
            dns = await ManagedNativeDns.ApplyAsync(iface, stage.DnsServers, authorization.Check, stop);
            dns.Check();
            void Publish(NativeObservation current) => observe?.Invoke(ActiveSessionEvidence.Capture(template.Protocol,current.Protocol,
                template.Id,stage.Organization,stage.Hub,iface.Index,iface.Local.ToString(),lease!.AllowedPrefixes,stage.Mode,
                current,lease.ExpiresAt,lease.PolicyRevision,control.Machine,template.Base.ClientSha256,lease.DnsServers));
            Publish(observation); transportStatus?.Invoke(template.Protocol); ready(true);
            long renewal = Stopwatch.GetTimestamp();
            while (true)
            {
                await Task.Delay(500, stop); authorization.Check(); iface.Check(); routes?.Check(); dns.Check(); underlay.Check();
                observation = await session.ObserveAsync(stop);
                ActiveSessionEvidence.RequireNative(observation, template.Protocol, iface.Index, iface.Local.ToString());
                if (!observation.Negotiated || observation.InterfaceIndex != iface.Index || observation.LocalAddress != iface.Local.ToString())
                    throw new IOException("Session native perdue ou remplacée");
                Publish(observation);
                if (Stopwatch.GetElapsedTime(renewal) < TimeSpan.FromSeconds(30)) continue;
                if (L3ActiveSession.RequirePolicyService) await InstalledPolicy.Require(template.Base, stop);
                request = control.Request(stage.LeaseId); user = await control.AuthorizeAsync(request, stop);
                replay.Accept("user", user.Value.PolicyRevision, user.Value.Sequence);
                if (user.Value.PolicyRevision != stage.PolicyRevision) throw new AuthenticationException("Droits révisés ; nouvelle connexion requise");
                var nextEnvelope = await control.RenewAsync(new(stage.LeaseId, leaseEnvelope!, request, user.Envelope), stop);
                var next = ManagedNativeContract.Verify<ManagedNativeLease>(nextEnvelope, control.Settings.PublicKey);
                ManagedNativeTrust.Lease(next, stage, reply.Stage, iface.Local.ToString());
                replay.Accept("lease", next.PolicyRevision, next.Sequence);
                if (session is ManagedOpenVpnClientRuntime community)
                    await community.SetLeaseDeadlineAsync(next, stop);
                authorization.Check(); authorization.Set(next.ExpiresAt); leaseEnvelope = nextEnvelope; lease = next; renewal = Stopwatch.GetTimestamp();
            }
        }
        finally
        {
            ready(false); transportStatus?.Invoke(null); CryptographicOperations.ZeroMemory(reply.SecretMaterial);
            // Revocation of the server gate does not require another Kerberos
            // authentication. For an unconfirmed stage the server accepts Stage
            // as the local close proof or expires the short reservation itself.
            try { using var close = new CancellationTokenSource(TimeSpan.FromSeconds(8)); await control.CloseAsync(new(stage.LeaseId, leaseEnvelope ?? reply.Stage), close.Token); }
            catch (Exception e) { cleanupErrors.Add(new IOException("Fermeture de l'admission native non confirmée", e)); }
            authorization.Close();
            try { if (dns is not null) await dns.DisposeAsync(); } catch (Exception e) { cleanupErrors.Add(e); }
            try { if (session is not null) await session.DisposeAsync(); routes?.ConfirmRemoved(); } catch (Exception e) { cleanupErrors.Add(e); }
            try { underlay?.Dispose(); } catch (Exception e) { cleanupErrors.Add(e); }
            if (cleanupErrors.Count != 0)
            {
                string marker = Path.Combine(L3ActiveProfiles.DirectoryPath, "managed-native-" + template.Id + ".quarantine");
                using var file = new FileStream(marker, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
                file.Write("managed_native_cleanup_unconfirmed"u8); file.Flush(true);
                throw new AggregateException("Nettoyage natif géré non confirmé", cleanupErrors);
            }
        }
    }
}
