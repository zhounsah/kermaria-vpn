using System.Collections.Immutable;
using System.Net;
using System.Net.NetworkInformation;
using Kermaria.ManagedAdapters;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed class ManagedWintunSessions(
    Func<ManagedWintunBinding, L3ActiveProfile, bool>? cleanupObservation = null,
    TimeSpan? shutdownLimit = null)
{
    private readonly TimeSpan stopLimit = shutdownLimit is { } requested && requested > TimeSpan.Zero &&
        requested <= TimeSpan.FromSeconds(20) ? requested : TimeSpan.FromSeconds(20);
    private sealed record Active(ManagedSessionLease Lease, L3ActiveProfile Access, ManagedWintunBinding Binding,
        CancellationTokenSource Stop, Task Ready, Task Run, TransportObservation Transport)
    {
        internal CancellationState CancellationState = new(Stop);
        internal CancellationTokenRegistration LifetimeRegistration;
    }

    private sealed class CancellationState(CancellationTokenSource source)
    {
        // Every cancellation, including a withdrawn Always On lifetime, goes
        // through this owner. Retain the first task until callbacks drain.
        internal Task? Completion;
        private bool retired;
        internal Task Cancel()
        {
            lock (this)
            {
                if (retired) return Task.CompletedTask;
                if (Completion is null)
                {
                    Completion = ConfirmCancellation(source.CancelAsync());
                    ObserveLateFault(Completion);
                }
                return Completion;
            }
        }
        internal CancellationTokenRegistration Bind(CancellationToken lifetime) =>
            lifetime.UnsafeRegister(static state => _ = ((CancellationState)state!).Cancel(), this);
        internal bool TryRetire(Func<bool> clean)
        {
            lock (this)
            {
                if (retired || Completion is { IsCompletedSuccessfully: false } || !clean()) return false;
                retired = true;
                return true;
            }
        }
    }
    private sealed class TransportObservation { internal string? Value; internal long ConnectedAtTicks; }
    private readonly Dictionary<Guid, Active> active = [];
    internal string? Transport
    {
        get
        {
            var running = active.Values.Where(item => item.Ready.IsCompletedSuccessfully && !item.Run.IsCompleted).ToArray();
            var values = running.Select(item => Volatile.Read(ref item.Transport.Value)).Distinct().ToArray();
            return values.Length == 1 ? values[0] : null;
        }
    }

    internal ImmutableArray<ManagedSessionLease> Leases => [.. active.Values.Select(item => item.Lease)];

    internal ImmutableArray<ActiveAdapterSession> Reservations =>
        [.. active.Values.Select(item => new ActiveAdapterSession(item.Lease.Target, item.Lease.Id))];

    internal DateTimeOffset? ConnectedAt(Guid id)
    {
        var item = active.Values.SingleOrDefault(session => session.Lease.Id == id && session.Ready.IsCompletedSuccessfully && !session.Run.IsCompleted && !session.Stop.IsCancellationRequested);
        long ticks = item is null ? 0 : Interlocked.Read(ref item.Transport.ConnectedAtTicks);
        return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
    }

    internal ImmutableArray<ManagedSessionObservation> Observe() =>
        [.. active.Values.Select(item => new ManagedSessionObservation(item.Lease.Id, item.Lease.Target,
            item.Run.IsCompleted ? ManagedSessionPhase.Faulted :
            item.Stop.IsCancellationRequested ? ManagedSessionPhase.Stopping :
            item.Ready.IsCompletedSuccessfully ? ManagedSessionPhase.Connected : ManagedSessionPhase.Connecting, item.Lease.Mode))];

    internal bool ConflictsWithTransport(NetworkSettings network, IReadOnlyList<IPAddress> endpoints) =>
        active.Values.Any(item => ManagedSessionPolicy.CoversTransport(item.Binding.Network, endpoints) ||
            ManagedSessionPolicy.CoversTransport(network, Endpoints(item.Access)));

    internal static IPAddress[] Endpoints(L3ActiveProfile profile) =>
        [IPAddress.Parse(profile.TransportLocalIp), IPAddress.Parse(profile.TransportRemoteIp),
            .. (profile.TlsEndpoints ?? []).Select(endpoint => IPAddress.Parse(endpoint.Address)),
            .. (ActiveHttpProxy.Parse(profile.HttpProxy) is { } proxy ? new[] { proxy.Endpoint.Address } : [])];

    internal bool Uses(Guid adapterId) => active.ContainsKey(adapterId);
    internal bool Connected(SessionTarget target, Guid id) => active.TryGetValue(target.AdapterId, out var session) &&
        session.Lease.Target == target && session.Lease.Id == id && session.Ready.IsCompletedSuccessfully && !session.Run.IsCompleted;

    internal static L3ActiveProfile ValidateAccess(MachineProfile profile, MachineScope scope)
    {
        var access = L3ActiveProfiles.Load().SingleOrDefault(item => item.Id == profile.AccessProfileId);
        if (access is null || access.Organization != scope.OrganizationId ||
            access.WindowsAuthenticationEndpoint is not null || access.AutomaticTransportBinding ||
            profile.Network.AddressMode != AddressMode.Assigned || access.NetworkAccessEndpoint is null &&
            (!profile.Network.Routes.IsEmpty || !profile.Network.DnsServers.IsEmpty) ||
            !profile.Network.Addresses.SequenceEqual([access.LocalIp + "/30"]) ||
            profile.AllowedTrafficModes.Contains(TrafficMode.FullTunnel) && access.NetworkAccessEndpoint is null)
            throw new InvalidDataException("Profil machine L3 direct absent ou incompatible.");
        WintunIpConfigActive.ValidatePair(IPAddress.Parse(access.LocalIp), IPAddress.Parse(access.PeerIp));
        if (CarriesTransport(profile.Network, access, access))
            throw new InvalidDataException("La route du tunnel recouvre son transport.");
        return access;
    }

    internal async Task ConnectAsync(DesiredConfiguration configuration, SessionTarget target, Guid id,
        TrafficMode mode, ManagedWintunBinding binding, CancellationToken stop, CancellationToken sessionLifetime = default)
    {
        Prune();
        var profile = ManagedSessionPolicy.RequireCompatible(configuration, target, mode, [.. active.Values.Select(item => item.Lease)]);
        var access = ValidateAccess(profile, configuration.Scope);
        // Do not start a TLS handshake against a known-down local transport. Windows
        // can report that local failure as an ambiguous authentication error; that
        // error must still remain non-retryable when a handshake was actually tried.
        if (!ActiveTransportBinding.IsAssigned(IPAddress.Parse(access.TransportLocalIp), access.AdapterName))
            throw new IOException("Interface de transport du profil administré indisponible.");
        var adapter = configuration.Adapters.Single(item => item.Id == target.AdapterId);
        if (adapter.MacHex is not null && !string.Equals(adapter.MacHex,
            Convert.ToHexString(NetworkGrantVerifier.Mac(access.LocalMac)), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("MAC du profil L3 differente de la MAC selectionnee pour la carte.");
        if (active.Values.Any(item => item.Access.Hub == access.Hub && item.Access.Port == access.Port ||
            CarriesTransport(item.Binding.Network, item.Access, access) || CarriesTransport(binding.Network, access, item.Access)))
            throw new InvalidOperationException("Conflit de port ou de transport entre sessions.");

        var source = new CancellationTokenSource();
        var cancellationState = new CancellationState(source);
        var lifetimeRegistration = cancellationState.Bind(sessionLifetime);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var transport = new TransportObservation();
        var run = L3ActiveSession.RunAsync(access.Id, running =>
        {
            if (running)
            {
                Interlocked.CompareExchange(ref transport.ConnectedAtTicks, DateTimeOffset.UtcNow.UtcTicks, 0);
                ready.TrySetResult();
            }
        }, source.Token, transportStatus: value => Volatile.Write(ref transport.Value, value), managedAdapter: binding,
            expectedProfileHash: InstalledPolicy.Hash(access));
        var session = new Active(new(id, target, mode), access, binding, source, ready.Task, run, transport)
        { CancellationState = cancellationState, LifetimeRegistration = lifetimeRegistration };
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

    internal Task DisconnectIfPresentAsync(SessionTarget target, Guid id, CancellationToken stop) =>
        active.TryGetValue(target.AdapterId, out var session) && session.Lease.Target == target && session.Lease.Id == id
            ? StopAsync(session, stop) : Task.CompletedTask;

    internal void Prune()
    {
        foreach (var session in active.Values.Where(session => session.Run.IsCompleted).ToArray())
        {
            // Observe any task exception without mistaking an uncertain native cleanup for a clean release.
            _ = session.Run.Exception;
            // Retirement and cancellation share a lock. A later lifetime
            // cancellation sees the retired state and cannot race release.
            if (session.CancellationState.TryRetire(() => Clean(session)))
                Release(session);
        }
    }

    internal async Task<bool> DrainAsync(CancellationToken stop)
    {
        var sessions = active.Values.ToArray();
        var cancellations = Task.WhenAll(sessions.Select(CancelSession));
        ObserveLateFault(cancellations);
        var pending = Task.WhenAll(sessions.Select(session => session.Run));
        ObserveLateFault(pending);
        await cancellations.WaitAsync(stop);
        try { await pending.WaitAsync(stop); }
        catch (Exception) when (pending.IsCompleted) { }
        Prune();
        return active.Count == 0;
    }

    internal async Task StopAllAsync()
    {
        var sessions = active.Values.ToArray();
        using var deadline = new CancellationTokenSource(stopLimit);
        var cancellations = Task.WhenAll(sessions.Select(CancelSession));
        ObserveLateFault(cancellations);
        var pending = Task.WhenAll(sessions.Select(session => session.Run));
        ObserveLateFault(pending);
        try { await cancellations.WaitAsync(deadline.Token); }
        catch (OperationCanceledException error) when (deadline.IsCancellationRequested)
        {
            throw new InvalidOperationException("Arrêt des sessions : annulation native non confirmée.", error);
        }
        try { await pending.WaitAsync(deadline.Token); }
        catch (Exception) { /* Completion is insufficient: inspect OS cleanup below. */ }
        Prune();
        if (active.Count != 0)
            throw new InvalidOperationException("Arrêt des sessions : nettoyage ou propriété non confirmés.");
    }

    private async Task StopAsync(Active session, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(stopLimit);
        var cancellation = CancelSession(session);
        ObserveLateFault(session.Run);
        try
        {
            await cancellation.WaitAsync(deadline.Token);
            try { await session.Run.WaitAsync(deadline.Token); }
            catch (OperationCanceledException) when (session.Run.IsCompleted && session.Stop.IsCancellationRequested) { }
            catch (Exception) when (session.Run.IsFaulted) { }
        }
        catch (OperationCanceledException error) when (deadline.IsCancellationRequested && !stop.IsCancellationRequested)
        {
            throw new TimeoutException("Arrêt de session non confirmé dans le délai.", error);
        }
        if (!session.CancellationState.TryRetire(() => Clean(session)))
            throw new InvalidOperationException("Le retrait des adresses de session est incertain.");
        Release(session);
    }

    private static Task CancelSession(Active session) => session.CancellationState.Cancel();

    private static async Task ConfirmCancellation(Task cancellation)
    {
        try { await cancellation.ConfigureAwait(false); }
        catch (Exception error) { throw new InvalidOperationException("Annulation de session non confirmée.", error); }
    }

    private static void ObserveLateFault(Task task) =>
        _ = task.ContinueWith(completed => { _ = completed.Exception; }, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    private void Release(Active session)
    {
        active.Remove(session.Lease.Target.AdapterId);
        session.LifetimeRegistration.Dispose();
        session.Stop.Dispose();
    }

    private bool Clean(Active session) => cleanupObservation is null
        ? InspectNativeCleanup(session) : cleanupObservation(session.Binding, session.Access);

    private static bool InspectNativeCleanup(Active session)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
            Guid.TryParse(item.Id, out var id) && id == session.Binding.WindowsInterfaceId);
        if (adapter is null)
            return true;
        var properties = adapter.GetIPProperties();
        var local = IPAddress.Parse(session.Access.LocalIp);
        uint index = (uint)(properties.GetIPv4Properties()?.Index ?? 0);
        var expectedRoutes = Networks(session.Binding.Network, session.Access)
            .Concat(session.Binding.Mode == TrafficMode.FullTunnel ? InternetIpv4.RoutingPrefixes : []).ToArray();
        return !properties.UnicastAddresses.Any(item => item.Address.Equals(local)) &&
            !properties.DnsAddresses.Any(item => item.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) &&
            !properties.GatewayAddresses.Any(item => item.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) &&
            (index == 0 || !new WindowsRouteApi().List().Any(route =>
                route.InterfaceIndex == index && expectedRoutes.Any(prefix =>
                    prefix.BaseAddress.Equals(new IPAddress(BitConverter.GetBytes(route.Destination))) &&
                    prefix.PrefixLength == System.Numerics.BitOperations.PopCount(route.Mask))));
    }

    private static IEnumerable<IPNetwork> Networks(NetworkSettings network, L3ActiveProfile profile)
    {
        var bytes = IPAddress.Parse(profile.LocalIp).GetAddressBytes();
        bytes[3] &= 0xfc;
        return network.Routes.Select(NetworkGrantVerifier.Prefix).Append(new IPNetwork(new IPAddress(bytes), 30));
    }

    internal static bool CarriesTransport(NetworkSettings network, L3ActiveProfile profile, L3ActiveProfile transport)
    {
        var paths = Networks(network, profile);
        var endpoints = Endpoints(transport);
        return paths.Any(path => endpoints.Any(path.Contains));
    }
}
