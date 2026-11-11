using System.Collections.Immutable;
using System.Net;
using System.Net.NetworkInformation;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal sealed class ManagedWintunSessions
{
    private sealed record Active(ManagedSessionLease Lease, L3ActiveProfile Access, ManagedWintunBinding Binding,
        CancellationTokenSource Stop, Task Ready, Task Run);
    private readonly Dictionary<Guid, Active> active = [];

    internal ImmutableArray<ActiveAdapterSession> Reservations =>
        [.. active.Values.Select(item => new ActiveAdapterSession(item.Lease.Target, item.Lease.Id))];

    internal ImmutableArray<ManagedSessionObservation> Observe() =>
        [.. active.Values.Select(item => new ManagedSessionObservation(item.Lease.Id, item.Lease.Target,
            item.Run.IsCompleted ? ManagedSessionPhase.Faulted :
            item.Stop.IsCancellationRequested ? ManagedSessionPhase.Stopping :
            item.Ready.IsCompletedSuccessfully ? ManagedSessionPhase.Connected : ManagedSessionPhase.Connecting))];

    internal bool Uses(Guid adapterId) => active.ContainsKey(adapterId);
    internal bool Connected(SessionTarget target, Guid id) => active.TryGetValue(target.AdapterId, out var session) &&
        session.Lease.Target == target && session.Lease.Id == id && session.Ready.IsCompletedSuccessfully && !session.Run.IsCompleted;

    internal static L3ActiveProfile ValidateAccess(MachineProfile profile, MachineScope scope)
    {
        var access = L3ActiveProfiles.Load().SingleOrDefault(item => item.Id == profile.AccessProfileId);
        if (access is null || access.Organization != scope.OrganizationId || access.NetworkAccessEndpoint is not null ||
            access.WindowsAuthenticationEndpoint is not null || access.AutomaticTransportBinding || access.DnsServers is { Length: > 0 } ||
            profile.Network.AddressMode != AddressMode.Assigned || !profile.Network.Routes.IsEmpty || !profile.Network.DnsServers.IsEmpty ||
            !profile.Network.Addresses.SequenceEqual([access.LocalIp + "/30"]) ||
            !profile.AllowedTrafficModes.SequenceEqual([TrafficMode.AllowedNetworks]))
            throw new InvalidDataException("Profil machine L3 direct absent ou incompatible.");
        WintunIpConfigActive.ValidatePair(IPAddress.Parse(access.LocalIp), IPAddress.Parse(access.PeerIp));
        if (CarriesTransport(access, access))
            throw new InvalidDataException("La route du tunnel recouvre son transport.");
        return access;
    }

    internal async Task ConnectAsync(DesiredConfiguration configuration, SessionTarget target, Guid id,
        TrafficMode mode, ManagedWintunBinding binding, CancellationToken stop)
    {
        Prune();
        var profile = ManagedSessionPolicy.RequireCompatible(configuration, target, mode, [.. active.Values.Select(item => item.Lease)]);
        var access = ValidateAccess(profile, configuration.Scope);
        if (active.Values.Any(item => item.Access.Hub == access.Hub && item.Access.Port == access.Port ||
            CarriesTransport(item.Access, access) || CarriesTransport(access, item.Access)))
            throw new InvalidOperationException("Conflit de port ou de transport entre sessions.");

        var source = new CancellationTokenSource();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var run = L3ActiveSession.RunAsync(access.Id, running =>
        {
            if (running)
                ready.TrySetResult();
        }, source.Token, managedAdapter: binding);
        var session = new Active(new(id, target, mode), access, binding, source, ready.Task, run);
        active.Add(target.AdapterId, session);
        try
        {
            var completed = await Task.WhenAny(ready.Task, run).WaitAsync(TimeSpan.FromSeconds(30), stop);
            if (completed == run || run.IsCompleted)
            {
                await run;
                throw new InvalidOperationException("Le tunnel s’est arrêté avant confirmation.");
            }
        }
        catch
        {
            await StopAsync(session, CancellationToken.None);
            throw;
        }
    }

    internal async Task DisconnectAsync(SessionTarget target, Guid id, CancellationToken stop)
    {
        if (!active.TryGetValue(target.AdapterId, out var session) ||
            session.Lease.Target != target || session.Lease.Id != id)
            throw new InvalidOperationException("La session ciblée a changé.");
        await StopAsync(session, stop);
    }

    internal void Prune()
    {
        foreach (var session in active.Values.Where(session => session.Run.IsCompleted).ToArray())
        {
            // Observe any task exception without mistaking an uncertain native cleanup for a clean release.
            _ = session.Run.Exception;
            if (Clean(session))
                Release(session);
        }
    }

    internal async Task<bool> DrainAsync(CancellationToken stop)
    {
        var sessions = active.Values.ToArray();
        await Task.WhenAll(sessions.Select(session => session.Stop.CancelAsync()));
        var pending = Task.WhenAll(sessions.Select(session => session.Run));
        try { await pending.WaitAsync(stop); }
        catch (Exception) when (pending.IsCompleted) { }
        Prune();
        return active.Count == 0;
    }

    internal async Task StopAllAsync()
    {
        var sessions = active.Values.ToArray();
        await Task.WhenAll(sessions.Select(session => session.Stop.CancelAsync()));
        try { await Task.WhenAll(sessions.Select(session => session.Run)).WaitAsync(TimeSpan.FromSeconds(20)); }
        catch (Exception) { /* Only completed sessions are released before the service stops. */ }
        foreach (var session in sessions.Where(session => session.Run.IsCompleted))
            Release(session);
    }

    private async Task StopAsync(Active session, CancellationToken stop)
    {
        await session.Stop.CancelAsync();
        try { await session.Run.WaitAsync(TimeSpan.FromSeconds(20), stop); }
        catch (OperationCanceledException) when (session.Run.IsCompleted && session.Stop.IsCancellationRequested) { }
        catch (Exception) when (session.Run.IsFaulted) { }
        if (!Clean(session))
            throw new InvalidOperationException("Le retrait des adresses de session est incertain.");
        Release(session);
    }

    private void Release(Active session)
    {
        active.Remove(session.Lease.Target.AdapterId);
        session.Stop.Dispose();
    }

    private static bool Clean(Active session)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
            Guid.TryParse(item.Id, out var id) && id == session.Binding.WindowsInterfaceId);
        if (adapter is null)
            return true;
        var properties = adapter.GetIPProperties();
        var local = IPAddress.Parse(session.Access.LocalIp);
        var bytes = local.GetAddressBytes();
        bytes[3] &= 0xfc;
        uint destination = BitConverter.ToUInt32(bytes);
        uint mask = BitConverter.ToUInt32(new byte[] { 255, 255, 255, 252 });
        uint index = (uint)(properties.GetIPv4Properties()?.Index ?? 0);
        return !properties.UnicastAddresses.Any(item => item.Address.Equals(local)) &&
            !properties.DnsAddresses.Any(item => item.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) &&
            !properties.GatewayAddresses.Any(item => item.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) &&
            (index == 0 || !new WindowsRouteApi().List().Any(route =>
                route.InterfaceIndex == index && route.Destination == destination && route.Mask == mask));
    }

    private static bool CarriesTransport(L3ActiveProfile profile, L3ActiveProfile transport)
    {
        var bytes = IPAddress.Parse(profile.LocalIp).GetAddressBytes();
        bytes[3] &= 0xfc;
        var connected = new IPNetwork(new IPAddress(bytes), 30);
        return connected.Contains(IPAddress.Parse(transport.TransportRemoteIp)) ||
            connected.Contains(IPAddress.Parse(transport.TransportLocalIp)) ||
            (transport.TlsEndpoints ?? []).Any(endpoint => connected.Contains(IPAddress.Parse(endpoint.Address)));
    }
}
