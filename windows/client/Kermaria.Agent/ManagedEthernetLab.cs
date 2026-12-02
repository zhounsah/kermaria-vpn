using System.Collections.Immutable;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal sealed record ManagedEthernetBinding(Guid AdapterId, string InstanceHex, string MacHex,
    string? PnpInstanceId = null, Guid? WindowsInterfaceId = null, bool AllowRename = false, bool AllowRemoval = false, ManagedEthernetPackage? CreatePackage = null);

internal sealed class ManagedEthernetLab
{
    private const string SystemSid = "S-1-5-18";
    private static readonly SecurityIdentifier TunnelServiceSid =
        new("S-1-5-80-1107441238-1123046810-916690085-3504379696-1910670467");
    private sealed record Active(ManagedSessionLease Lease, PilotProfile Profile, MachineProfile Managed,
        ManagedAdapter Adapter, PilotControllerLab Controller, ManagedEthernetNetwork? Network);
    private readonly Dictionary<Guid, ManagedEthernetBinding> bindings;
    private readonly Dictionary<Guid, Active> sessions = [];
    private readonly Dictionary<Guid, Guid> lastWindowsInterfaces = [];

    internal ManagedEthernetLab(ManagedEthernetBinding[]? configured)
    {
        configured ??= [];
        if (configured.Length > 32 || configured.Any(binding => binding is null || binding.AdapterId == Guid.Empty ||
            !Hex(binding.InstanceHex, 32) || !Hex(binding.MacHex, 12) ||
            !ValidLifecycleBinding(binding)) ||
            configured.Select(binding => binding.AdapterId).Distinct().Count() != configured.Length ||
            configured.Select(binding => binding.InstanceHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != configured.Length ||
            configured.Select(binding => binding.MacHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != configured.Length ||
            configured.Where(binding => binding.PnpInstanceId is not null).GroupBy(binding => binding.PnpInstanceId, StringComparer.OrdinalIgnoreCase).Any(group => group.Count() > 1) ||
            configured.Where(binding => binding.WindowsInterfaceId is not null).GroupBy(binding => binding.WindowsInterfaceId).Any(group => group.Count() > 1))
            throw new InvalidDataException("Rattachements Ethernet LAB_ONLY invalides ou dupliqués.");
        bindings = configured.ToDictionary(binding => binding.AdapterId);
    }

    internal bool CanObserve(Guid id) => bindings.ContainsKey(id);
    internal bool Uses(Guid id) => sessions.ContainsKey(id);
    internal ImmutableArray<ManagedSessionLease> Leases => [.. sessions.Values.Select(session => session.Lease)];

    internal AdapterObservation Observe(ManagedAdapter adapter)
    {
        if (!bindings.TryGetValue(adapter.Id, out var binding))
            return new(adapter.Id, adapter.Generation, AdapterStatus.Unavailable, null, null, []);
        if (adapter.MacHex is not null && !string.Equals(binding.MacHex, adapter.MacHex, StringComparison.OrdinalIgnoreCase))
            return new(adapter.Id, adapter.Generation, AdapterStatus.Unavailable, null, null, []);
        var match = Resolve(adapter.Id);
        if (match is null)
        {
            var status = binding.PnpInstanceId is not null && !ConfirmedAbsent(binding)
                ? AdapterStatus.Unavailable : AdapterStatus.Missing;
            return new(adapter.Id, adapter.Generation, status, null, null, []);
        }

        var (miniport, nic) = match.Value;
        return new(adapter.Id, adapter.Generation, AdapterStatus.Present, miniport.InterfaceGuid, nic.Name,
            [.. Addresses(nic.GetIPProperties()).Select(address => $"{address.Address}/{address.PrefixLength}")]);
    }

    private static bool ValidLifecycleBinding(ManagedEthernetBinding binding) =>
        binding.WindowsInterfaceId != Guid.Empty &&
        (binding.CreatePackage is { } package
            ? package.Valid() && binding.WindowsInterfaceId is null &&
                string.Equals(binding.PnpInstanceId, ManagedEthernetPnP.ManagedInstance(binding.AdapterId), StringComparison.Ordinal)
            : (binding.PnpInstanceId is null) == (binding.WindowsInterfaceId is null) &&
                (binding.PnpInstanceId is not null ? ManagedEthernetPnP.ValidRootInstance(binding.PnpInstanceId)
                    : !binding.AllowRename && !binding.AllowRemoval));

    internal void RequireCreation(ManagedAdapter adapter)
    {
        RequireTunnelToken();
        if (!bindings.TryGetValue(adapter.Id, out var binding) || binding.CreatePackage is null || !ConfirmedAbsent(binding))
            throw new InvalidOperationException("Création Ethernet non autorisée ou présence PnP incertaine.");
        if (PilotMiniports.Discover().Any(miniport =>
            miniport.InstanceHex.Equals(binding.InstanceHex, StringComparison.OrdinalIgnoreCase) ||
            miniport.MacHex.Equals(binding.MacHex, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("L’identité ou le MAC du miniport est déjà utilisé.");
        ManagedEthernetPnP.VerifyPackage(binding.CreatePackage);
    }

    internal async Task<AdapterObservation> CreateAsync(ManagedAdapter adapter, CancellationToken stop)
    {
        RequireCreation(adapter);
        var binding = bindings[adapter.Id];
        ManagedEthernetPnP.Create(adapter.Id, binding.InstanceHex, binding.MacHex, binding.CreatePackage!, stop);
        for (int attempt = 0; attempt < 12; attempt++)
        {
            stop.ThrowIfCancellationRequested();
            var observation = Observe(adapter);
            if (observation.Status == AdapterStatus.Present)
                return observation;
            await Task.Delay(TimeSpan.FromMilliseconds(250), stop);
        }
        throw new IOException("Le nouveau miniport ou son interface Windows reste à confirmer.");
    }

    internal Guid RequireCreatedInterface(ManagedAdapter adapter, Guid? observedWindowsId)
    {
        RequireTunnelToken();
        if (bindings[adapter.Id].CreatePackage is null)
            throw new InvalidOperationException("Création Ethernet non autorisée.");
        return RequireTarget(new(AdapterChangeKind.Create, adapter, observedWindowsId)).InterfaceGuid;
    }

    internal void RequireRetirement(ManagedAdapter adapter)
    {
        _ = RequireLifecycleBinding(adapter.Id, remove: true);
    }

    internal Guid RequireRename(AdapterChange change)
    {
        _ = RequireLifecycleBinding(change.Adapter.Id, remove: false);
        return RequireTarget(change).InterfaceGuid;
    }

    internal async Task RemoveAsync(AdapterChange change, CancellationToken stop)
    {
        var binding = RequireLifecycleBinding(change.Adapter.Id, remove: true);
        var miniport = RequireTarget(change);
        stop.ThrowIfCancellationRequested();
        ManagedEthernetPnP.RemoveLeaf(miniport.PnpId);
        for (int attempt = 0; attempt < 12; attempt++)
        {
            if (ConfirmedAbsent(binding, miniport.InterfaceGuid))
                return;
            await Task.Delay(TimeSpan.FromMilliseconds(250), stop);
        }
        throw new IOException("Le retrait du miniport ou de son interface Windows reste à confirmer.");
    }

    private bool ConfirmedAbsent(ManagedEthernetBinding binding, Guid? observed = null)
    {
        Guid? previous = observed ?? binding.WindowsInterfaceId ??
            (lastWindowsInterfaces.TryGetValue(binding.AdapterId, out var id) ? id : null);
        return ManagedEthernetPnP.IsAbsent(binding.PnpInstanceId!) &&
            NetworkInterface.GetAllNetworkInterfaces().All(item =>
                !Guid.TryParse(item.Id, out var current) || current != previous);
    }

    private ManagedEthernetBinding RequireLifecycleBinding(Guid id, bool remove)
    {
        RequireTunnelToken();
        if (!bindings.TryGetValue(id, out var binding) || binding.PnpInstanceId is null || (binding.WindowsInterfaceId is null && binding.CreatePackage is null) ||
            (remove ? !binding.AllowRemoval : !binding.AllowRename))
            throw new UnauthorizedAccessException("Cycle PnP non autorisé pour ce miniport.");
        if (binding.CreatePackage is { } package)
            ManagedEthernetPnP.VerifyPackage(package);
        return binding;
    }

    private PilotMiniport RequireTarget(AdapterChange change)
    {
        var match = Resolve(change.Adapter.Id);
        if (match is null || match.Value.Miniport.InterfaceGuid != change.WindowsInterfaceId)
            throw new InvalidOperationException("La cible Ethernet a changé avant l’opération.");
        return match.Value.Miniport;
    }

    private static void RequireTunnelToken()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem || !new WindowsPrincipal(identity).IsInRole(TunnelServiceSid))
            throw new UnauthorizedAccessException("Jeton du service Tunnel LAB_ONLY requis pour Ethernet.");
    }

    internal PilotProfile ValidateProfile(MachineProfile profile, MachineScope scope)
    {
        RequireTunnelToken();

        var (miniport, nic) = Resolve(profile.AdapterId) ?? throw new InvalidDataException("Miniport Ethernet absent.");
        if (bindings[profile.AdapterId].CreatePackage is { } package)
            ManagedEthernetPnP.VerifyPackage(package);
        var (manifest, profiles) = PilotProfilesLab.LoadVersioned(MachineManifestLab.ProfilePath);
        var access = profiles.SingleOrDefault(item => item.Id == profile.AccessProfileId);
        if (manifest.Version != 2 || manifest.Organization != scope.OrganizationId || access is null ||
            access.L3Required || !access.Settings.ActiveTrialEnabled || !access.AuthorizedSids.Contains(SystemSid) ||
            access.Settings.Profile.Luid != miniport.Luid ||
            !Convert.ToHexString(access.Settings.Profile.InstanceId).Equals(miniport.InstanceHex, StringComparison.OrdinalIgnoreCase) ||
            !Convert.ToHexString(access.Settings.Profile.Mac).Equals(miniport.MacHex, StringComparison.OrdinalIgnoreCase) ||
            !profile.AllowedTrafficModes.SequenceEqual([TrafficMode.AllowedNetworks]))
            throw new InvalidDataException("Profil Ethernet machine LAB_ONLY incompatible.");
        if (profile.Network.AddressMode != AddressMode.Static && !MatchesNetwork(profile.Network, nic.GetIPProperties(), requireLease: false))
            throw new InvalidDataException("La configuration IPv4 Windows du miniport diffère du profil.");

        MachineEnrollmentLab.ValidateProfile(access);
        return access;
    }

    internal async Task ConnectAsync(DesiredConfiguration configuration, ManagedAdapter adapter, SessionTarget target,
        Guid id, TrafficMode mode, Action<string> audit, ManagedWintunSessions l3, CancellationToken stop,
        CancellationToken sessionLifetime = default)
    {
        var profile = configuration.Profiles.Single(item => item.Id == target.ProfileId);
        var access = ValidateProfile(profile, configuration.Scope);
        var endpoints = Endpoints(access.Settings);
        if (ManagedSessionPolicy.CoversTransport(profile.Network, endpoints) ||
            ConflictsWithTransport(profile.Network, endpoints) || l3.ConflictsWithTransport(profile.Network, endpoints))
            throw new InvalidOperationException("Le réseau Ethernet recouvre un chemin de contrôle.");
        PilotControllerLab? controller = null;
        controller = new PilotControllerLab([access], audit, async (settings, report, token) =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, sessionLifetime);
            await LabServiceSession.RunOnceAsync(settings, report, linked.Token, accepted => controller!.ObserveAccepted(settings, accepted));
        },
            PilotProfilesLab.MachineReadiness, requireAcceptedProof: true);

        var miniport = Resolve(adapter.Id)?.Miniport ?? throw new InvalidOperationException("Miniport disparu avant configuration.");
        await ManagedEthernetNetwork.RecoverAsync(miniport, stop);
        var currentNic = Resolve(adapter.Id)?.Nic ?? throw new InvalidOperationException("Interface disparue avant configuration.");
        var network = profile.Network.AddressMode == AddressMode.Static &&
            !MatchesNetwork(profile.Network, currentNic.GetIPProperties(), requireLease: false)
            ? await ManagedEthernetNetwork.ApplyAsync(miniport, profile.Network, stop) : null;
        try
        {
            var reply = controller.Handle(SystemSid, new(1, "", Guid.NewGuid(), "connect", access.Id, id, null));
            if (reply.result != "accepted")
                throw new InvalidOperationException("Admission Ethernet refusée.");
        }
        catch
        {
            await controller.StopAsync();
            if (network is not null) await network.DisposeAsync();
            throw;
        }
        var session = new Active(new(id, target, mode), access, profile, adapter, controller, network);
        sessions.Add(adapter.Id, session);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            while (true)
            {
                timeout.Token.ThrowIfCancellationRequested();
                var phase = Phase(session);
                if (phase == ManagedSessionPhase.Connected)
                    return;
                if (phase is ManagedSessionPhase.Stopping or ManagedSessionPhase.Faulted)
                    throw new IOException("Admission ou configuration Ethernet interrompue.");
                await Task.Delay(TimeSpan.FromMilliseconds(250), timeout.Token);
            }
        }
        catch (Exception error)
        {
            await StopAsync(session, CancellationToken.None);
            if (error is OperationCanceledException && !stop.IsCancellationRequested)
                throw new TimeoutException("Délai d’admission ou de bail DHCP dépassé.", error);
            throw;
        }
    }

    internal bool ProfileReady(MachineProfile profile, MachineScope scope)
    {
        try
        {
            _ = ValidateProfile(profile, scope);
            return true;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or
            NetworkInformationException or System.Security.Cryptography.CryptographicException or System.Security.SecurityException)
        {
            return false;
        }
    }

    internal ImmutableArray<ManagedDhcpLease> SampleDhcp(Guid snapshotId) =>
        [.. sessions.Values.Where(session => session.Managed.Network.AddressMode == AddressMode.Dhcp)
            .Select(session => ReadDhcp(session, snapshotId))];

    private ManagedDhcpLease ReadDhcp(Active session, Guid snapshotId)
    {
        var match = Resolve(session.Adapter.Id);
        if (match is null || Phase(session) != ManagedSessionPhase.Connected)
            throw new InvalidOperationException("Bail DHCP actif non confirmé.");
        var properties = match.Value.Nic.GetIPProperties();
        var addresses = Addresses(properties).Where(address => address.PrefixOrigin == PrefixOrigin.Dhcp && address.DhcpLeaseLifetime > 0)
            .Select(address => $"{address.Address}/{address.PrefixLength}").ToImmutableArray();
        if (addresses.IsEmpty)
            throw new InvalidOperationException("Bail DHCP préféré absent.");

        var rows = new WindowsRouteApi().List().Where(route => route.InterfaceIndex == (uint)match.Value.Miniport.InterfaceIndex).ToArray();
        if (rows.Any(route => route.Mask == 0))
            throw new InvalidOperationException("Route par défaut inattendue sur le miniport DHCP.");
        var routes = rows.Select(route => new IPNetwork(new IPAddress(BitConverter.GetBytes(route.Destination)),
                System.Numerics.BitOperations.PopCount(route.Mask)))
            .Where(prefix => prefix.BaseAddress.GetAddressBytes()[0] < 224)
            .Select(prefix => prefix.ToString()).Distinct().ToImmutableArray();
        var dns = properties.DnsAddresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork)
            .Select(address => address.ToString()).Distinct().ToImmutableArray();
        return new(snapshotId, session.Lease.Id, session.Lease.Target, match.Value.Miniport.InterfaceGuid,
            new(AddressMode.Static, addresses, routes, dns));
    }

    private NetworkSettings CurrentNetwork(Active session) => session.Managed.Network.AddressMode == AddressMode.Dhcp
        ? ReadDhcp(session, Guid.NewGuid()).Network : session.Managed.Network;

    internal bool ConflictsWithTransport(NetworkSettings network, IReadOnlyList<IPAddress> endpoints) =>
        sessions.Values.Any(session => ManagedSessionPolicy.CoversTransport(CurrentNetwork(session), endpoints) ||
            ManagedSessionPolicy.CoversTransport(network, Endpoints(session.Profile.Settings)));

    private static IPAddress[] Endpoints(LabServiceSettings settings) =>
        [settings.Local.Address, settings.Remote.Address, .. (settings.TlsEndpoints ?? []).Select(endpoint => endpoint.Address)];

    internal async Task StopConflictingDhcpAsync(DesiredConfiguration configuration, ImmutableArray<ManagedSessionLease> allSessions,
        ManagedWintunSessions l3, CancellationToken stop)
    {
        if (!sessions.Values.Any(session => session.Managed.Network.AddressMode == AddressMode.Dhcp))
            return;
        bool valid;
        try
        {
            var snapshotId = Guid.NewGuid();
            var effective = ManagedSessionPolicy.WithObservedDhcp(configuration, allSessions, SampleDhcp(snapshotId), snapshotId);
            foreach (var session in sessions.Values.Where(session => session.Managed.Network.AddressMode == AddressMode.Dhcp))
            {
                var network = effective.Profiles.Single(profile => profile.Id == session.Managed.Id).Network;
                var endpoints = Endpoints(session.Profile.Settings);
                if (ManagedSessionPolicy.CoversTransport(network, endpoints) ||
                    ConflictsWithTransport(network, endpoints) || l3.ConflictsWithTransport(network, endpoints))
                    throw new InvalidOperationException("Le bail DHCP recouvre un chemin de contrôle.");
            }
            valid = allSessions.All(session =>
            {
                _ = ManagedSessionPolicy.RequireCompatible(effective, session.Target, session.Mode,
                    [.. allSessions.Where(other => other.Id != session.Id)]);
                return true;
            });
        }
        catch (Exception error) when (error is InvalidOperationException or InvalidDataException or IOException or NetworkInformationException)
        {
            valid = false;
        }

        if (!valid)
            foreach (var session in sessions.Values.Where(session => session.Managed.Network.AddressMode == AddressMode.Dhcp).ToArray())
                await StopAsync(session, stop);
    }

    internal async Task StopIfUnexpectedGatewayAsync(CancellationToken stop)
    {
        foreach (var session in sessions.Values.ToArray())
            if (session.Controller.ManagedCleanupConfirmed || Phase(session) == ManagedSessionPhase.Faulted ||
                Resolve(session.Adapter.Id) is { } match && HasIpv4Gateway(match.Nic.GetIPProperties()))
                await StopAsync(session, stop);
    }

    internal async Task RecoverNetworksAsync(CancellationToken stop)
    {
        foreach (var id in bindings.Keys.Where(id => !sessions.ContainsKey(id)))
            if (Resolve(id) is { } match)
            {
                RequireTunnelToken();
                await ManagedEthernetNetwork.RecoverAsync(match.Miniport, stop);
            }
    }

    internal bool Connected(SessionTarget target, Guid id) =>
        sessions.TryGetValue(target.AdapterId, out var session) && session.Lease.Target == target &&
        session.Lease.Id == id && Phase(session) == ManagedSessionPhase.Connected;

    internal ImmutableArray<ManagedSessionObservation> ObserveSessions() =>
        [.. sessions.Values.Select(session => new ManagedSessionObservation(session.Lease.Id, session.Lease.Target,
            Phase(session), session.Lease.Mode))];

    internal DateTimeOffset? ConnectedAt(Guid id) => sessions.Values.SingleOrDefault(session =>
        session.Lease.Id == id && Phase(session) == ManagedSessionPhase.Connected)?.Controller.ManagedConnectedAt;

    internal async Task DisconnectAsync(SessionTarget target, Guid id, CancellationToken stop)
    {
        if (!sessions.TryGetValue(target.AdapterId, out var session) || session.Lease.Target != target || session.Lease.Id != id)
            throw new InvalidOperationException("La session Ethernet ciblée a changé.");
        await StopAsync(session, stop);
    }

    internal async Task<bool> DrainAsync(CancellationToken stop)
    {
        bool complete = true;
        foreach (var session in sessions.Values.ToArray())
            try { await StopAsync(session, stop); }
            catch (IOException) { complete = false; }
        return complete;
    }

    internal void Prune()
    {
        foreach (var session in sessions.Values.Where(session => session.Network is null && session.Controller.ManagedCleanupConfirmed).ToArray())
            sessions.Remove(session.Lease.Target.AdapterId);
    }

    private async Task StopAsync(Active session, CancellationToken stop)
    {
        await session.Controller.StopAsync().WaitAsync(stop);
        if (!session.Controller.ManagedCleanupConfirmed)
            throw new IOException("Révocation ou fermeture Ethernet non confirmée.");
        if (session.Network is not null)
            await session.Network.DisposeAsync();
        sessions.Remove(session.Lease.Target.AdapterId);
    }

    private ManagedSessionPhase Phase(Active session)
    {
        string state = session.Controller.ManagedState;
        if (state == "Disconnecting")
            return ManagedSessionPhase.Stopping;
        if (state is not ("Connecting" or "Connected"))
            return ManagedSessionPhase.Faulted;
        if (state == "Connected" && Resolve(session.Adapter.Id) is { } match)
        {
            var properties = match.Nic.GetIPProperties();
            if (HasIpv4Gateway(properties))
                return ManagedSessionPhase.Faulted;
            if (match.Nic.OperationalStatus == OperationalStatus.Up && MatchesNetwork(session.Managed.Network, properties, requireLease: true))
                return ManagedSessionPhase.Connected;
        }
        return ManagedSessionPhase.Connecting;
    }

    private (PilotMiniport Miniport, NetworkInterface Nic)? Resolve(Guid id)
    {
        if (!bindings.TryGetValue(id, out var binding))
            return null;
        var match = PilotMiniports.Discover().SingleOrDefault(miniport =>
            miniport.InstanceHex.Equals(binding.InstanceHex, StringComparison.OrdinalIgnoreCase) &&
            miniport.MacHex.Equals(binding.MacHex, StringComparison.OrdinalIgnoreCase));
        if (match is null)
            return null;
        if (binding.PnpInstanceId is not null &&
            (!binding.PnpInstanceId.Equals(match.PnpId, StringComparison.OrdinalIgnoreCase) ||
                binding.WindowsInterfaceId is Guid expected && expected != match.InterfaceGuid))
            throw new InvalidDataException("Le miniport ne correspond plus au rattachement PnP protégé.");
        if (binding.CreatePackage is { } package &&
            !string.Equals(match.PublishedInf, package.PublishedInf, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Le miniport n’utilise pas le paquet protégé attendu.");
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
            Guid.TryParse(item.Id, out var guid) && guid == match.InterfaceGuid);
        if (nic is null)
            return null;
        lastWindowsInterfaces[id] = match.InterfaceGuid;
        return (match, nic);
    }

    private static IEnumerable<UnicastIPAddressInformation> Addresses(IPInterfaceProperties properties) =>
        properties.UnicastAddresses.Where(address => address.Address.AddressFamily == AddressFamily.InterNetwork &&
            address.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred);

    private static bool MatchesNetwork(NetworkSettings network, IPInterfaceProperties properties, bool requireLease)
    {
        if (properties.GetIPv4Properties() is not { } ipv4 || HasIpv4Gateway(properties))
            return false;
        if (network.AddressMode == AddressMode.Dhcp)
            return ipv4.IsDhcpEnabled && (!requireLease || Addresses(properties).Any(address =>
                address.PrefixOrigin == PrefixOrigin.Dhcp && address.DhcpLeaseLifetime > 0));

        return network.AddressMode == AddressMode.Static && !ipv4.IsDhcpEnabled &&

            StaticRoutesAreLocal(network, ipv4.Index) &&
            properties.UnicastAddresses.Where(address => address.Address.AddressFamily == AddressFamily.InterNetwork &&
                (requireLease ? address.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred
                    : address.DuplicateAddressDetectionState is not (DuplicateAddressDetectionState.Duplicate or DuplicateAddressDetectionState.Invalid)))
                .Select(address => $"{address.Address}/{address.PrefixLength}").ToHashSet()
                .SetEquals(network.Addresses) &&
            properties.DnsAddresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork)
                .Select(address => address.ToString()).SequenceEqual(network.DnsServers);
    }

    private static bool StaticRoutesAreLocal(NetworkSettings network, int index)
    {
        var local = ManagedSessionPolicy.NetworkPrefixes(network);
        var requested = network.Routes.Select(IPNetwork.Parse).ToArray();
        var rows = new WindowsRouteApi().List().Where(route => route.InterfaceIndex == (uint)index).ToArray();
        if (requested.Any(prefix => !rows.Any(row => row.NextHop == 0 &&
            prefix.BaseAddress.Equals(new IPAddress(BitConverter.GetBytes(row.Destination))) &&
            prefix.PrefixLength == System.Numerics.BitOperations.PopCount(row.Mask))))
            return false;
        return rows.All(route =>
        {
            var destination = new IPAddress(BitConverter.GetBytes(route.Destination));
            int length = System.Numerics.BitOperations.PopCount(route.Mask);
            return route.NextHop == 0 && (route.Destination == uint.MaxValue && length == 32 ||
                destination.GetAddressBytes()[0] is >= 224 and < 240 && length >= 4 ||
                local.Any(prefix => length >= prefix.PrefixLength && prefix.Contains(destination)));
        });
    }

    private static bool HasIpv4Gateway(IPInterfaceProperties properties) =>
        properties.GatewayAddresses.Any(item => item.Address.AddressFamily == AddressFamily.InterNetwork &&
            !item.Address.Equals(IPAddress.Any));

    private static bool Hex(string? value, int length) =>
        value is not null && value.Length == length && value.Any(character => character != '0') && value.All(Uri.IsHexDigit);
}
