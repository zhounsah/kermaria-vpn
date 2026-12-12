using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed record ProfileClientAuthority(string IssuerSha256, string IssuerDerBase64, string RevocationListUrl);

internal sealed record L3ActiveProfile(string Id, string DisplayName, string LocalMac, string PeerMac, string LocalIp, string PeerIp,
    uint Port, ushort Vlan, ulong Revision, string AdapterName, string TransportLocalIp, string TransportRemoteIp,
    ushort TransportRemotePort, string ServerName, string Organization, string Hub, string RootSha256, string ClientSha256, string? DeploymentScope = null, string? NetworkAccessEndpoint = null, string[]? DnsServers = null,string? WindowsAuthenticationEndpoint=null,bool AutomaticTransportBinding=false, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ActiveTlsEndpoint[]? TlsEndpoints=null, string Protocol=Kermaria.ServiceProtocol.VpnProtocols.Kermaria, string? LabAuthorization=null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ActiveHttpProxy? HttpProxy=null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Uri? WssEndpoint=null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TlsServerCertificateSha256=null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Authentication = null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TrustedRootDerBase64 = null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool EthernetDhcp = false, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RevocationListUrl = null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ProfileClientAuthority? ClientCertificateAuthority = null, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PasswordNetworkGrantSigningSpki = null);
internal sealed record L3ActiveProfileDocument(string Mode, L3ActiveProfile[] Profiles);
internal static class L3ActiveProfiles
{
    internal static bool CanonicalService { get; set; }
    internal static string RootFor(string commonData, bool canonical) => canonical
        ? Path.Combine(commonData, "KermariaVPN", "Client")
        : Path.Combine(commonData, "KermariaVpnL3Active");
    internal static string DirectoryPath => RootFor(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), CanonicalService);
    internal static string UpdateTrustPath => CanonicalService
        ? Path.Combine(DirectoryPath, "update-config.json")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "ActiveUpdate", "update-config.json");
    internal static bool HasProfilesAt(string root) => Path.Exists(Path.Combine(root, "profiles.json")) || Path.Exists(Path.Combine(root, "imported-profiles"));
    internal static bool HasProfiles => HasProfilesAt(DirectoryPath);
    internal static IReadOnlyList<L3ActiveProfile> Load() => LoadDirectory(DirectoryPath);
    internal static IReadOnlyList<L3ActiveProfile> LoadDirectory(string root)
    {
        if (!HasProfilesAt(root)) return [];
        PilotProfilesLab.CheckDirectory(new(root));
        var paths = new List<string>();
        string legacy = Path.Combine(root, "profiles.json"), imported = Path.Combine(root, "imported-profiles");
        if (Path.Exists(legacy)) paths.Add(legacy);
        if (Path.Exists(imported))
        {
            PilotProfilesLab.CheckDirectory(new(imported));
            var importedPaths = Directory.EnumerateFiles(imported, "*.json").Take(129).Order(StringComparer.Ordinal).ToArray();
            if (importedPaths.Length > 128) throw new InvalidDataException("Trop de profils importés.");
            paths.AddRange(importedPaths);
        }
        if (paths.Count > 129) throw new InvalidDataException("Trop de documents de profils.");
        var profiles = paths.SelectMany(ReadDocument).ToArray();
        if (profiles.Length > 128 || profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != profiles.Length ||
            JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", profiles)).Length > 65536)
            throw new InvalidDataException("Profils ambigus ou trop volumineux.");
        return profiles;
    }
    private static IReadOnlyList<L3ActiveProfile> ReadDocument(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Profils absents ou redirigés");
        PilotProfilesLab.CheckDirectory(file.Directory!); PilotProfilesLab.CheckAcl(file.GetAccessControl());
        L3ServiceLab.RequireDacl(file.GetAccessControl());
        using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > 65536) throw new InvalidDataException("Taille de profils invalide");
        using var json = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 6 }); PilotProfilesLab.ValidateUnique(json.RootElement);
        var doc = json.Deserialize<L3ActiveProfileDocument>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }) ?? throw new InvalidDataException();
        if (doc.Mode != "ACTIVE_CANDIDATE" || doc.Profiles is null || doc.Profiles.Length > 128 || doc.Profiles.Any(p => p is null || !ValidId(p.Id) || p.Protocol != Kermaria.ServiceProtocol.VpnProtocols.Kermaria || string.IsNullOrWhiteSpace(p.DisplayName) || p.DisplayName.Length > 100 || p.DisplayName.Any(char.IsControl)) || doc.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != doc.Profiles.Length) throw new InvalidDataException("Profils invalides");
        foreach (var profile in doc.Profiles) _ = WssDataTransport.ProfileEndpoint(profile);
        return doc.Profiles;
    }
    internal static bool ValidId(string? id) => id is { Length: > 0 and <= 64 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
internal sealed record ManagedWintunBinding(string InternalName, string InterfaceAlias, Guid WindowsInterfaceId, NetworkSettings Network, TrafficMode Mode);

internal sealed class PasswordDnsReconciliationRequiredException(Exception? cause = null) :
    InvalidOperationException("Le DNS d’une session L3 précédente reste à réconcilier avant connexion.", cause);

internal static class L3ActiveSession
{
    internal static bool RequirePolicyService;
    internal static void RequirePasswordL3Admission(L3ActiveProfile profile, ReadOnlySpan<byte> mac,
        QuicAdmissionV3Lab admitted, QuicAdmissionV3Lab current)
    {
        if (current.DirectoryIdentity is not { Layer: 3 } identity || current.Revision != profile.Revision ||
            !current.MatchesAccess(profile.Organization, profile.Hub, profile.Port, profile.Vlan, mac))
            throw new AuthenticationException("Admission L3 Password incohérente");

        if (!ReferenceEquals(admitted, current) &&
            (admitted.DirectoryIdentity is not { Layer: 3 } expected ||
             current.Revision != admitted.Revision || current.ExpiresAtUnixSeconds != admitted.ExpiresAtUnixSeconds ||
             !CryptographicOperations.FixedTimeEquals(current.SessionId.Span, admitted.SessionId.Span) ||
             !CryptographicOperations.FixedTimeEquals(identity.Nonce.AsSpan(), expected.Nonce.AsSpan()) ||
             !CryptographicOperations.FixedTimeEquals(identity.SubjectHash.AsSpan(), expected.SubjectHash.AsSpan())))
            throw new AuthenticationException("Session L3 Password différente de l’admission initiale");
    }

    internal static async Task RevalidateTransportAsync(IActiveTransport transport, CandidateVpnRevocation? fresh, CancellationToken stop)
    {
        if (transport is IPeriodicRevocationTransport periodic)
            await periodic.RevalidateAsync(stop).ConfigureAwait(false);
        else if (fresh is not null)
            await fresh.RunSessionCheckAsync(transport.CheckRevocation, stop).ConfigureAwait(false);
        else
        {
            stop.ThrowIfCancellationRequested();
            await Task.Run(transport.CheckRevocation).ConfigureAwait(false);
            stop.ThrowIfCancellationRequested();
        }
    }
    internal static async Task SuperviseAsync(Task[] tasks, CancellationTokenSource linked, Action onReady, Action onStopped)
    {
        var failures = new FrameBridgeFailures();
        try
        {
            if (tasks.FirstOrDefault(task => task.IsCompleted) is { } completed)
            { await completed; throw new IOException("Session stopped before readiness"); }
            onReady();
            await await Task.WhenAny(tasks);
        }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            try { onStopped(); } catch (Exception error) { failures.Add(error); }
            try { linked.Cancel(); } catch (Exception error) { failures.Add(error); }
            await failures.DrainAsync(tasks);
        }
        failures.ThrowIfAny();
    }
    internal static async Task ReceiveAsync(Func<CancellationToken, ValueTask<byte[]?>> read, Action check,
        Func<byte[], byte[]> decode, Func<byte[], bool> write, bool discardInvalidFrames, CancellationToken stop,
        Func<byte[], CancellationToken, ValueTask<bool>>? handleControl = null)
    {
        await Task.Yield();
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            var frame = await read(stop);
            stop.ThrowIfCancellationRequested();
            if (frame is null) throw new EndOfStreamException();
            check();
            if (handleControl is not null && await handleControl(frame, stop).ConfigureAwait(false)) continue;
            stop.ThrowIfCancellationRequested();
            byte[] packet;
            try { packet = decode(frame); }
            catch (InvalidDataException) when (discardInvalidFrames) { continue; }
            stop.ThrowIfCancellationRequested();
            check();
            stop.ThrowIfCancellationRequested();
            if (!write(packet)) throw new IOException("Anneau Wintun plein");
        }
    }

    // The server router resolves its explicitly configured L3 neighbor by
    // ARP. Wintun cannot answer Ethernet frames, so reply only to the exact
    // configured router identity and exact local address, on this admission.
    internal static byte[]? CreateRouterArpReply(byte[] frame, byte[] localMac, byte[] routerMac, IPAddress local, IPAddress router)
    {
        if (frame.Length != 60 || localMac.Length != 6 || routerMac.Length != 6 ||
            local.AddressFamily != AddressFamily.InterNetwork || router.AddressFamily != AddressFamily.InterNetwork ||
            !frame.AsSpan(0, 6).SequenceEqual(new byte[] { 255, 255, 255, 255, 255, 255 }) ||
            !frame.AsSpan(6, 6).SequenceEqual(routerMac) ||
            !frame.AsSpan(12, 10).SequenceEqual(new byte[] { 8, 6, 0, 1, 8, 0, 6, 4, 0, 1 }) ||
            !frame.AsSpan(22, 6).SequenceEqual(routerMac) ||
            !frame.AsSpan(28, 4).SequenceEqual(router.GetAddressBytes()) ||
            frame.AsSpan(32, 6).IndexOfAnyExcept((byte)0) >= 0 ||
            !frame.AsSpan(38, 4).SequenceEqual(local.GetAddressBytes()) ||
            frame.AsSpan(42).IndexOfAnyExcept((byte)0) >= 0)
            return null;
        byte[] reply = new byte[60];
        routerMac.CopyTo(reply, 0); localMac.CopyTo(reply, 6);
        new byte[] { 8, 6, 0, 1, 8, 0, 6, 4, 0, 2 }.CopyTo(reply, 12);
        localMac.CopyTo(reply, 22); local.GetAddressBytes().CopyTo(reply, 28);
        routerMac.CopyTo(reply, 32); router.GetAddressBytes().CopyTo(reply, 38);
        return reply;
    }

    internal static async ValueTask<bool> TryReplyRouterArpAsync(byte[] frame, byte[] localMac, byte[] routerMac,
        IPAddress local, IPAddress router, Action check, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> write, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        byte[]? reply = CreateRouterArpReply(frame, localMac, routerMac, local, router);
        if (reply is null) return false;
        check();
        stop.ThrowIfCancellationRequested();
        await write(reply, stop).ConfigureAwait(false);
        return true;
    }
    internal static void ValidateAddressingLayer(L3ActiveProfile profile, byte layer)
    {
        if (profile.EthernetDhcp && (layer != 2 || profile.LocalIp != "" || profile.PeerIp != "" || profile.PeerMac != ""))
            throw new InvalidDataException("Le profil Ethernet DHCP exige une connexion L2 sans adresses VPN statiques.");
    }

    internal static void ValidatePasswordGrantProfile(L3ActiveProfile profile)
    {
        if (profile.PasswordNetworkGrantSigningSpki is not { } spki) return;
        if (profile.Authentication != "DirectoryPassword" || profile.EthernetDhcp || profile.LabAuthorization is not null ||
            !CandidateVpnRevocation.ValidScope(profile.DeploymentScope) || profile.NetworkAccessEndpoint is not null ||
            profile.WindowsAuthenticationEndpoint is not null || profile.DnsServers is { Length: > 0 } ||
            profile.Protocol != Kermaria.ServiceProtocol.VpnProtocols.Kermaria)
            throw new InvalidDataException("Ancrage réseau réservé au profil commercial Password L3");
        try { PasswordNetworkGrantVerifier.ValidateAnchor(spki); }
        catch (FormatException error) { throw new InvalidDataException("Ancrage réseau Password invalide", error); }
    }

    internal static async Task WatchPasswordGrantLifetimeAsync(PasswordNetworkGrant grant, TimeProvider clock, CancellationToken stop)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            DateTimeOffset now = clock.GetUtcNow();
            PasswordNetworkGrantVerifier.CheckLifetime(grant, now);
            TimeSpan remaining = grant.ExpiresAt - now;
            await Task.Delay(remaining < TimeSpan.FromSeconds(1) ? remaining : TimeSpan.FromSeconds(1), clock, stop);
        }
    }

    internal static NetworkChangeSet PasswordDnsChangeSet(string profileId, PasswordNetworkGrant grant,
        Guid interfaceId, uint interfaceIndex)
    {
        var dns = grant.Dns.Select(entry => new SplitDns(entry.Suffix, entry.Servers.ToArray())).ToArray();
        return new(profileId, new Guid(grant.Generation), interfaceId.ToString("D"), checked((int)interfaceIndex),
            grant.Routes.ToArray(), dns, [], dns);
    }

    internal static void ReconcilePasswordDnsJournal(INetworkJournal? journal, Func<NetworkOperation[], bool> confirmAbsent)
    {
        try
        {
            if (journal is null || NetworkChangeManager.TryReconcileAbsentDns(journal, confirmAbsent)) return;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            JsonException or System.Management.ManagementException or System.ComponentModel.Win32Exception or TimeoutException)
        {
            throw new PasswordDnsReconciliationRequiredException(error);
        }
        throw new PasswordDnsReconciliationRequiredException();
    }

    internal static async Task RunAsync(string id, Action<bool> ready, CancellationToken stop, System.Security.Principal.WindowsIdentity? windowsIdentity = null,
        Action<string?>? transportStatus = null, ManagedWintunBinding? managedAdapter = null,
        Action<Kermaria.ServiceProtocol.VpnSessionObservation>? observe = null, string? selectedProtocol = null,
        DirectoryCredential? directoryCredential = null, byte layer = 3, Guid? ethernetAdapter = null, string? expectedProfileHash = null,
        Action? reconnectAuthorization = null, bool isAutomaticReconnect = false, Action<string>? reportGrantStage = null)
    {
        var managed = ManagedNativeTemplates.Load().SingleOrDefault(p => p.Id == id);
        if ((managed is not null || NativeClientProfiles.Load().Any(p => p.Id == id)) && (directoryCredential is not null || layer != 3))
            throw new InvalidDataException("Authentification ou couche incompatible avec ce moteur natif");
        if (managed is not null && managedAdapter is not null) throw new InvalidDataException("Profil natif incompatible avec la carte Wintun administrée.");
        if (managed is not null)
        {
            if (selectedProtocol is not null) ActiveProtocolSelection.RequireSelected(managed.Protocol, selectedProtocol);
            await ManagedNativeSession.RunAsync(managed, windowsIdentity ?? throw new UnauthorizedAccessException("Identité Windows explicite requise"), ready, stop, transportStatus, observe, managed.OpenVpn);
            return;
        }
        var native = NativeClientProfiles.Load().SingleOrDefault(p => p.Id == id);
        if (native is not null && managedAdapter is not null) throw new InvalidDataException("Profil natif incompatible avec la carte Wintun administrée.");
        if (native is not null)
        {
            if (selectedProtocol is not null) ActiveProtocolSelection.RequireSelected(native.Protocol, selectedProtocol);
            string sid = windowsIdentity?.User?.Value ?? throw new UnauthorizedAccessException("Identité Windows explicite requise pour le laboratoire natif");
            await NativeClientSession.RunAsync(native, sid, ready, stop, transportStatus, observe);
            return;
        }
        var p = L3ActiveProfiles.Load().SingleOrDefault(x => x.Id == id) ?? throw new InvalidDataException("Profil inconnu");
        InstalledPolicy.RequireSnapshot(p, expectedProfileHash);
        ValidatePasswordGrantProfile(p);
        if (layer is not (2 or 3) || (layer == 2) != (ethernetAdapter is not null) ||
            (layer == 2 && ((directoryCredential is null && p.Authentication != "CommercialCertificate") || managedAdapter is not null)))
            throw new InvalidDataException("Choix de couche ou d’adaptateur invalide");
        ValidateAddressingLayer(p, layer);
        if (p.Authentication is not (null or "Certificate" or "CommercialCertificate" or "DirectoryPassword") ||
            (p.Authentication == "DirectoryPassword") != (directoryCredential is not null))
            throw new AuthenticationException("Méthode d’authentification incompatible avec le profil");
        if (selectedProtocol is not null) ActiveProtocolSelection.RequireSelected(p.Protocol, selectedProtocol);
        var labAuthorization = p.LabAuthorization is null ? null : SignedLabL3Authorization.Validate(p);
        if (managedAdapter is not null)
        {
            if (p.PasswordNetworkGrantSigningSpki is not null && managedAdapter.Mode == TrafficMode.FullTunnel)
                throw new InvalidDataException("La sortie Internet n'est pas couverte par le droit Password.");
            if (p.WindowsAuthenticationEndpoint is not null || p.NetworkAccessEndpoint is null &&
                (!managedAdapter.Network.Routes.IsEmpty || !managedAdapter.Network.DnsServers.IsEmpty))
                throw new InvalidDataException("Profil machine L3 incompatible avec les droits de gestion demandés.");
        }
        string interfaceAlias = managedAdapter?.InterfaceAlias ?? p.AdapterName;
        ActiveProtocolSelection.RequireImplemented(p.Protocol);
        if(RequirePolicyService)await InstalledPolicy.Require(p,stop);
        static byte[] Hex(string text, int length) => text is not null && text.Length == length * 2 && text.All(Uri.IsHexDigit) ? Convert.FromHexString(text) : throw new InvalidDataException("Identité invalide");
        static IPAddress Ip(string text) => IPAddress.TryParse(text, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork ? ip : throw new InvalidDataException("IPv4 invalide");
        if (layer == 2)
        {
            var endpoints = ActiveTlsSelection.ProfileEndpoints(p);
            var physical = ActiveHttpProxy.Parse(p.HttpProxy);
            var target = physical?.Endpoint ?? new IPEndPoint(Ip(endpoints[0].Address), endpoints[0].Port);
            var binding = p.AutomaticTransportBinding ?
                (directoryCredential is not null ? PasswordReconnectIntent.ResolvePhysical(() => ActiveTransportBinding.Resolve(p, target.Address, target.Port)) :
                    ActiveTransportBinding.Resolve(p, target.Address, target.Port)) : Ip(p.TransportLocalIp);
            if (directoryCredential is not null)
                PasswordReconnectIntent.RequireExplicitRetryBinding(isAutomaticReconnect, p.AutomaticTransportBinding,
                    () => ActiveTransportBinding.IsAssigned(binding, p.AdapterName));
            using var issuer = ProfileTrustRoot.Load(p);
            using var certificate = string.IsNullOrEmpty(p.ClientSha256) ? null : LabServiceCertificates.Find(StoreName.My, Hex(p.ClientSha256, 32), true);
            if (certificate is not null && !certificate.HasPrivateKey) throw new AuthenticationException("Clé client absente");
            var revocation = CandidateVpnRevocation.Load(p);
            await ActiveEthernetSession.RunObservedAsync(p, ethernetAdapter!.Value, directoryCredential, issuer, certificate,
                revocation, binding, physical, labAuthorization, ready, transportStatus, stop, reconnectAuthorization, observe);
            return;
        }
        var local = Ip(p.LocalIp); var peer = Ip(p.PeerIp); WintunIpConfigActive.ValidatePair(local, peer);
        var wssEndpoint = WssDataTransport.ProfileEndpoint(p);
        var tlsEndpoints = WssDataTransport.ProfileTargets(p, wssEndpoint);
        var firstTarget = tlsEndpoints[0];
        var rip = Ip(firstTarget.Address);
        var targetIp = rip;
        var proxy = ActiveHttpProxy.ForProfile(p.HttpProxy, local, peer);
        var physicalEndpoint = proxy?.Endpoint ?? new IPEndPoint(rip, firstTarget.Port);
        var lip = p.AutomaticTransportBinding
            ? (directoryCredential is not null
                ? PasswordReconnectIntent.ResolvePhysical(() => ActiveTransportBinding.Resolve(p with { AdapterName = interfaceAlias }, physicalEndpoint.Address, physicalEndpoint.Port))
                : ActiveTransportBinding.Resolve(p with { AdapterName = interfaceAlias }, physicalEndpoint.Address, physicalEndpoint.Port))
            : Ip(p.TransportLocalIp);
        if (directoryCredential is not null)
            PasswordReconnectIntent.RequireExplicitRetryBinding(isAutomaticReconnect, p.AutomaticTransportBinding,
                () => ActiveTransportBinding.IsAssigned(lip, interfaceAlias));
        if (IPAddress.Any.Equals(lip) || IPAddress.Any.Equals(rip) || IPAddress.IsLoopback(lip) || IPAddress.IsLoopback(rip) || p.TransportRemotePort == 0 || p.Port == 0 || p.Vlan is < 1 or > 4094 || p.Revision == 0 || !L3ActiveProfiles.ValidId(p.Organization) || !L3ActiveProfiles.ValidId(p.Hub) || string.IsNullOrWhiteSpace(p.ServerName) || string.IsNullOrWhiteSpace(p.AdapterName) || p.AdapterName.Length > 127 || p.AdapterName.Any(char.IsControl)) throw new InvalidDataException("Configuration invalide");
        byte[] mac = Hex(p.LocalMac, 6), peerMac = Hex(p.PeerMac, 6); var codec = new IpOverEthernetAdapter(mac, peerMac, local, peer);
        using X509Certificate2 root = ProfileTrustRoot.Load(p);
        using X509Certificate2? client = string.IsNullOrEmpty(p.ClientSha256) && directoryCredential is not null ? null : LabServiceCertificates.Find(StoreName.My, Hex(p.ClientSha256, 32), true);
        if (client is not null && !client.HasPrivateKey) throw new AuthenticationException("Clé client absente");
        var freshRevocation=CandidateVpnRevocation.Load(p);
        WssDataTransport.RequireFresh(wssEndpoint, freshRevocation);
        // V1 network grants bind a certificate, not the authenticated KVP4 subject.
        // Keep Password L3 on the profile pair until a verified grant is available.
        if (directoryCredential is not null && p.NetworkAccessEndpoint is not null)
            throw new AuthenticationException("Droits réseau signés liés au sujet AD indisponibles");
        var networkProfile = managedAdapter is null ? p : p with { DnsServers = managedAdapter.Network.DnsServers.ToArray() };
        var network = p.NetworkAccessEndpoint is null ? null :
            await BetaNetworkClient.OpenAsync(networkProfile, client ?? throw new AuthenticationException("Les droits réseau exigent actuellement un certificat client"), root, freshRevocation, stop, windowsIdentity,
                managedAdapter?.Network.Routes.ToArray(), managedAdapter?.Mode == TrafficMode.FullTunnel);
        // A route lease may already have reported uncertain cleanup. Preserve
        // that failure and the session cause if disposing its owner fails too.
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        if(networkProfile.DnsServers is {Length:>0}&&network is null)throw new InvalidDataException("DNS explicites réservés aux droits réseau signés");
        if (proxy is not null) TlsTransportActive.ValidateEndpoint(new IPEndPoint(lip, 0), proxy.Endpoint, p.ServerName, labAuthorization);
        foreach (var endpoint in tlsEndpoints)
        {
            var address = Ip(endpoint.Address);
            TlsTransportActive.ValidateEndpoint(new IPEndPoint(lip, 0), new IPEndPoint(address, endpoint.Port), p.ServerName, labAuthorization);
        }
        async Task<IActiveTransport> ConnectPath(ActiveTlsPath path, Uri? wss, CancellationToken cancellation)
        {
            var physical = path.Physical;
            var binding = p.AutomaticTransportBinding ? (directoryCredential is not null ?
                PasswordReconnectIntent.ResolvePhysical(() => ActiveTransportBinding.Resolve(p with { AdapterName = interfaceAlias }, physical.Address, physical.Port)) :
                ActiveTransportBinding.Resolve(p with { AdapterName = interfaceAlias }, physical.Address, physical.Port)) : lip;
            IActiveTransport result = wss is null
                ? await TlsTransportActive.ConnectAsync(new IPEndPoint(binding, 0), path.Target, p.ServerName, root, client, p.Organization, p.Hub, freshRevocation, cancellation, labAuthorization, path.Proxy, path.EffectiveServerPin(p), directoryCredential, layer, p.Authentication == "CommercialCertificate", path.AdditionalServerCertificateSha256, p.PasswordNetworkGrantSigningSpki is null ? null : p)
                : await WssDataTransport.ConnectViaAsync(wss, new IPEndPoint(binding, 0), path, p, root, client,
                    freshRevocation!, directoryCredential, layer, labAuthorization, cancellation);
            lip = binding; rip = path.RouteExclusion; targetIp = path.Target.Address;
            return result;
        }
        void ReportGrantStage(string stage)
        {
            if (p.PasswordNetworkGrantSigningSpki is not null) reportGrantStage?.Invoke(stage);
        }
        ReportGrantStage("transport_and_grant");
        IActiveTransport connected = await WssDataTransport.SelectAsync(p, freshRevocation, proxy,
            (path, cancellation) => ConnectPath(path, null, cancellation),
            (uri, path, cancellation) => ConnectPath(path, uri, cancellation), stop);
        var transport = connected;
        bool channelCloseAttempted = false;
        async ValueTask CloseChannel()
        {
            if (channelCloseAttempted) return;
            channelCloseAttempted = true;
            await transport.DisposeAsync();
        }
        async Task RunOwnedL3()
        {
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        var a = transport.Admission;
        var passwordGrant = a.PasswordGrant;
        if ((p.PasswordNetworkGrantSigningSpki is not null) != (passwordGrant is not null))
            throw new AuthenticationException("Droit réseau Password requis ou inattendu");
        if (passwordGrant is { Dns.Length: > 0 })
        {
            ReportGrantStage("signed_dns_requires_reversible_policy");
            WindowsCimNrptApi.RequireReversibleWrites();
        }
        ReportGrantStage("dns_journal_preflight");
        using var dnsJournal = passwordGrant is null ? null
            : new ProtectedNetworkJournal(L3ActiveProfiles.DirectoryPath, "password-network-dns");
        ReconcilePasswordDnsJournal(dnsJournal, operations => new WindowsCimNrptApi().ConfirmJournalAbsence(
            operations, () => WindowsNrptEmptyInventory.ConfirmAsync(stop).GetAwaiter().GetResult()));
        BetaNetworkRoutes? passwordRoutes = null;
        var passwordResolvers = passwordGrant?.Dns.SelectMany(dns => dns.Servers).Distinct(StringComparer.Ordinal)
            .Select(IPAddress.Parse).ToArray() ?? [];
        void CheckAdmission()
        {
            labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
            if (directoryCredential is not null)
                RequirePasswordL3Admission(p, mac, a, transport.Admission);
            else if (!mac.AsSpan().SequenceEqual(a.Mac.Span) || a.Port != p.Port || a.Vlan != p.Vlan ||
                (network is null ? a.Revision != p.Revision : a.Revision < p.Revision))
                throw new AuthenticationException("Admission incohérente");
            _ = a.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            if (passwordGrant is not null) PasswordNetworkGrantVerifier.CheckLifetime(passwordGrant, DateTimeOffset.UtcNow);
            passwordRoutes?.Check();
            network?.Check();
        }
        CheckAdmission();
        if (passwordGrant is not null)
            codec = new IpOverEthernetAdapter(mac, peerMac, local, peer, passwordGrant.Routes);
        ReportGrantStage("wintun_open");
        var device = WintunDevice.Load(Path.Combine(AppContext.BaseDirectory, "wintun.dll"), WintunDevice.OfficialAmd64Sha256);
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        if (managedAdapter is null)
            device.Open(p.AdapterName, true, "Kermaria", L3ActiveAdapterIdentity.ForProfile(p.Organization, p.Hub, p.Id));
        else
        {
            device.Open(managedAdapter.InternalName, create: false);
            if (device.GetInterfaceGuid() != managedAdapter.WindowsInterfaceId)
                throw new InvalidDataException("Identité de carte Wintun administrée incohérente.");
        }
        device.Start();
        CheckAdmission();
        ReportGrantStage("wintun_pair");
        var ip = await WintunIpConfigActive.ConfigureAsync(device, local, peer, stop, network?.DnsServers());
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        CheckAdmission();
        IDisposable? routes = network?.ApplyRoutes(device.GetInterfaceIndex(),rip);
        if (passwordGrant is not null)
        {
            ReportGrantStage("signed_routes");
            passwordRoutes = new BetaNetworkRoutes(device.GetInterfaceIndex(), peer, rip, additionalEndpoints: [targetIp]);
            try { passwordRoutes.Apply(passwordGrant.Routes); routes = passwordRoutes; }
            catch (Exception failure)
            {
                try { passwordRoutes.Dispose(); }
                catch (Exception cleanup) { throw new AggregateException("Nettoyage des routes Password incomplet", failure, cleanup); }
                throw;
            }
        }
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        uint ownedIndex = device.GetInterfaceIndex();
        Guid ownedId = device.GetInterfaceGuid();
        void CheckPasswordResolverRoutes()
        {
            foreach (var resolver in passwordResolvers)
                if (resolver.Equals(rip) || resolver.Equals(targetIp) ||
                    ManagedNativeNetwork.GetBestRoute(ManagedNativeNetwork.Number(resolver), 0, out var route) != 0 ||
                    route.InterfaceIndex != ownedIndex)
                    throw new InvalidDataException("Le résolveur signé n’est pas dirigé vers l’interface Wintun détenue.");
        }
        NetworkChangeManager? scopedDns = null;
        if (dnsJournal is not null && passwordResolvers.Length != 0)
        {
            ReportGrantStage("signed_dns");
            CheckAdmission();
            CheckPasswordResolverRoutes();
            var verifier = new WindowsIpv4RouteBackend(new WindowsRouteApi(), (identity, index) =>
            {
                WintunIpConfigActive.RequireInterfaceId(ownedId, identity);
                if (index != ownedIndex || device.GetInterfaceIndex() != ownedIndex || device.GetInterfaceGuid() != ownedId)
                    throw new InvalidDataException("Identité Wintun changée pendant la configuration DNS.");
            });
            scopedDns = new NetworkChangeManager(new NetworkBackendRouter(verifier,
                new WindowsNrptBackend(new WindowsCimNrptApi(), "KermariaVPN-PasswordL3-")), dnsJournal, preflightBeforeApply: true);
            scopedDns.ApplyConnected(PasswordDnsChangeSet(p.Id, passwordGrant!, ownedId, ownedIndex));
        }
        await WintunDevice.RunWithCleanupAsync(async () =>
        {
        async Task CheckTransportRevocation(CancellationToken cancellation)
        {
            await RevalidateTransportAsync(transport, freshRevocation, cancellation);
        }
        ReportGrantStage("post_configuration_revocation");
        CheckAdmission(); await CheckTransportRevocation(stop);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop);
        async Task Tx()
        {
            await Task.Yield();
            var batch = new List<ReadOnlyMemory<byte>>(QuicFrameCodecLab.MaximumBatchFrames);
            while (true)
            {
                linked.Token.ThrowIfCancellationRequested();
                var packet = await device.ReadPacketAsync(linked.Token);
                batch.Clear();
                // Aucun délai d'agrégation : drainer seulement ce qui est déjà prêt.
                for (int count = 0; count < QuicFrameCodecLab.MaximumBatchFrames; count++)
                {
                    CheckAdmission();
                    try { batch.Add(network?.Encode(packet) ?? codec.EncodePacket(packet)); }
                    catch (InvalidDataException) { }
                    if (count + 1 == QuicFrameCodecLab.MaximumBatchFrames) break;
                    packet = device.TryReadPacket();
                    if (packet is null) break;
                }
                CheckAdmission();
                if (batch.Count != 0) await PasswordReconnectIntent.WriteBatchAsync(transport, batch, linked.Token);
            }
        }
        Task Rx() => ReceiveAsync(token => PasswordReconnectIntent.ReadTransportAsync(transport, token), CheckAdmission, frame => network?.Decode(frame) ?? codec.DecodeFrame(frame),
            device.TryWritePacket, network is null, linked.Token,
            network is null && (directoryCredential is not null || p.Authentication == "CommercialCertificate")
                ? (frame, token) => TryReplyRouterArpAsync(frame, mac, peerMac, local, peer, CheckAdmission,
                    (reply, cancellation) => PasswordReconnectIntent.WriteBatchAsync(transport, [reply], cancellation), token)
                : null);
         void Publish()
        {
            if (observe is null) return;
            var rights = network?.SessionGrant();
            observe(ActiveSessionEvidence.Capture(p.Protocol, transport.Kind, p.Id, p.Organization, p.Hub,
                device.GetInterfaceIndex(), p.LocalIp, rights?.AllowedPrefixes ?? passwordGrant?.Routes ?? [], p.DeploymentScope ?? "ACTIVE_CANDIDATE",
                expires: rights?.ExpiresAt ?? passwordGrant?.ExpiresAt ?? ActiveSessionEvidence.AdmissionExpiry(a),
                revision: rights?.ConfigurationRevision ?? ActiveSessionEvidence.AdmissionRevision(a), certificate: p.ClientSha256,
                authorizedDns: network?.DnsServers().Select(address => address.ToString()).ToArray() ??
                    passwordResolvers.Select(address => address.ToString()).ToArray()));
        }
        async Task Watch()
        {
            await Task.Yield();
            var nextPolicy = DateTimeOffset.UtcNow.AddSeconds(15);
            while (true)
            {
                labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
                CheckAdmission();
                CheckPasswordResolverRoutes();
                if (!ActiveTransportBinding.IsAssigned(lip, interfaceAlias))
                    throw new PasswordReconnectPhysicalLossObservedException();
                await CheckTransportRevocation(linked.Token);
                if (RequirePolicyService && DateTimeOffset.UtcNow >= nextPolicy)
                {
                    await InstalledPolicy.Require(p, linked.Token);
                    nextPolicy = DateTimeOffset.UtcNow.AddSeconds(15);
                }
                if (network is not null) await network.RefreshIfDue(linked.Token);
                Publish();
                await Task.Delay(TimeSpan.FromSeconds(1), linked.Token);
            }
        }
        async Task CheckLabExpiry()
        {
            while (true)
            {
                labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
                await Task.Delay(TimeSpan.FromSeconds(1), linked.Token);
            }
        }
        Task tx = Tx(), rx = Rx(), watch = Watch(), expiry = CheckLabExpiry();
        Task[] sessionTasks = passwordGrant is null ? [tx, rx, watch, expiry] :
            [tx, rx, watch, expiry, WatchPasswordGrantLifetimeAsync(passwordGrant, TimeProvider.System, linked.Token)];
        async Task SuperviseTransport()
        {
            try
            {
                await SuperviseAsync(sessionTasks, linked,
                    () => { Publish(); transportStatus?.Invoke(transport.Kind); ready(true); },
                    () => { try { ready(false); } finally { transportStatus?.Invoke(null); } });
            }
            catch (Exception error) when (PasswordReconnectIntent.OnlyObservedTransportLoss(error))
            {
                if (!ActiveTransportBinding.IsAssigned(lip, interfaceAlias))
                    throw new PasswordReconnectPhysicalLossObservedException(error);
                throw;
            }
        }
        // Stop the authenticated data channel before releasing OS networking.
        // The outer cleanup remains the guard for failures before this point.
        await WintunDevice.RunWithCleanupAsync(SuperviseTransport, CloseChannel);
        }, () => { scopedDns?.ReconcileAndRollback(); return ValueTask.CompletedTask; });
        }, () => { routes?.Dispose(); return ValueTask.CompletedTask; });
        }, ip.DisposeAsync);
        }, device.DisposeAsync);
        }, CloseChannel);
        }
        if (directoryCredential is not null)
        {
            CancellationToken callerStop = stop;
            using var ownedStop = CancellationTokenSource.CreateLinkedTokenSource(callerStop);
            stop = ownedStop.Token;
            await PasswordReconnectEthernetLifetime.RunAsync(
                () => PasswordReconnectEthernetLifetime.RunWithPhysicalWatchAsync(RunOwnedL3, ownedStop,
                    () => !ActiveTransportBinding.IsAssigned(lip, interfaceAlias), TimeSpan.FromMilliseconds(250)),
                () => ValueTask.CompletedTask, () => ValueTask.CompletedTask,
                () => !ActiveTransportBinding.IsAssigned(lip, interfaceAlias), callerStop);
        }
        else await RunOwnedL3();
        }, () => { network?.Dispose(); return ValueTask.CompletedTask; });
    }
}
