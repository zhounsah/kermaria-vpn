using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

// Created only after a successful authenticated L2 admission and binding check.
internal sealed class StaleEthernetProfileException() : AuthenticationException("Profil Ethernet à renouveler");

// Binds a selected Ethernet access adapter to a commercial TLS admission.
internal static class ActiveEthernetSession
{
    internal static void RequireTapAdmission(QuicAdmissionV3Lab admission, L3ActiveProfile? profile,
        string organization, string hub, byte[] mac)
    {
        if (!admission.MatchesAccess(organization, hub, profile?.Port ?? admission.Port, profile?.Vlan ?? admission.Vlan, mac))
            throw new AuthenticationException("Admission TAP incohérente");
        if (profile is null || admission.Revision == profile.Revision) return;
        // A newer revision alone is actionable only for an authenticated L2
        // Password admission. Never identify other binding or security errors.
        if (admission.Revision > profile.Revision && profile.Authentication == "DirectoryPassword" &&
            admission.DirectoryIdentity is { Layer: 2 })
        {
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            throw new StaleEthernetProfileException();
        }
        throw new AuthenticationException("Admission TAP incohérente");
    }

    internal static Task CancelOnWatchTermination(Task watch, CancellationTokenSource lifetime) =>
        watch.ContinueWith(_ => lifetime.Cancel(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    internal static async Task WatchPhysicalBindingAsync(Func<bool> unavailable, CancellationToken stop, TimeSpan interval)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            if (unavailable()) throw new PasswordReconnectPhysicalLossObservedException();
            await Task.Delay(interval, stop).ConfigureAwait(false);
        }
    }

    private static async Task FirstWatchAsync(Task watch, Task? physicalWatch)
    {
        if (physicalWatch is null) { await watch.ConfigureAwait(false); return; }
        await await Task.WhenAny(watch, physicalWatch).ConfigureAwait(false);
    }

    internal static void RequireTapWatch(Task watch, CancellationToken stop, Action? authorization = null)
    {
        if (watch.IsCompleted)
        {
            watch.GetAwaiter().GetResult();
            throw new AuthenticationException("Surveillance de session arrêtée");
        }
        stop.ThrowIfCancellationRequested();
        authorization?.Invoke();
        if (watch.IsCompleted)
        {
            watch.GetAwaiter().GetResult();
            throw new AuthenticationException("Surveillance de session arrêtée");
        }
        stop.ThrowIfCancellationRequested();
    }

    internal static async Task AwaitTapPreparationAsync(Task watch, Task preparation, CancellationTokenSource lifetime)
    {
        var first = await Task.WhenAny(watch, preparation).ConfigureAwait(false);
        if (first == watch || watch.IsCompleted)
        {
            var failures = new FrameBridgeFailures();
            try { lifetime.Cancel(); } catch (Exception error) { failures.Add(error); }
            await failures.DrainAsync(watch, preparation).ConfigureAwait(false);
            failures.ThrowIfAny();
            if (watch.IsCanceled) throw new OperationCanceledException(lifetime.Token);
            throw new AuthenticationException("Surveillance de session arrêtée");
        }
        await preparation.ConfigureAwait(false);
        RequireTapWatch(watch, lifetime.Token);
    }

    // Both pumps and the DHCP observer must already be running. Attribution
    // proves local lease ownership only; it is not a traffic observation.
    internal static async Task AwaitTapReadinessAsync(Task frames, Task watch, Task? dhcpMonitor,
        Func<CancellationToken, Task>? waitForLease, Func<bool>? leaseAttributed,
        Action authorize, Func<Task> publishReady, CancellationToken stop)
    {
        void Check()
        {
            RequireTapWatch(watch, stop, authorize);
            RequireTapTaskRunning(frames, "tap_frames_stopped_before_ready");
            if (dhcpMonitor is not null) RequireTapTaskRunning(dhcpMonitor, "tap_dhcp_monitor_stopped_before_ready");
        }

        Check();
        if (waitForLease is not null)
        {
            if (dhcpMonitor is null || leaseAttributed is null) throw new InvalidDataException("tap_dhcp_attribution_unavailable");
            Task attribution = waitForLease(stop);
            Task first = await Task.WhenAny(attribution, frames, watch, dhcpMonitor).ConfigureAwait(false);
            if (first != attribution)
            {
                await first.ConfigureAwait(false);
                throw new InvalidDataException("tap_prerequisite_stopped_before_ready");
            }
            await attribution.ConfigureAwait(false);
            Check();
            if (!leaseAttributed()) throw new InvalidDataException("tap_dhcp_attribution_unavailable");
        }
        Check();
        if (waitForLease is not null && !leaseAttributed!()) throw new InvalidDataException("tap_dhcp_attribution_unavailable");
        stop.ThrowIfCancellationRequested();
        await publishReady().ConfigureAwait(false);
    }

    private static void RequireTapTaskRunning(Task task, string message)
    {
        if (!task.IsCompleted) return;
        task.GetAwaiter().GetResult();
        throw new InvalidDataException(message);
    }

    internal static async Task PublishTapReadinessAsync(SemaphoreSlim observationGate, bool useDhcp, Task watch, Task frames, Task? dhcpMonitor,
        Func<bool>? leaseAttributed, Action authorize, Action publishTransport, Action publishReady, CancellationToken stop)
    {
        bool acquired = false;
        try
        {
            if (useDhcp)
            {
                using var gateStop = CancellationTokenSource.CreateLinkedTokenSource(stop);
                Task gateWait = observationGate.WaitAsync(gateStop.Token);
                var prerequisites = new List<Task> { gateWait, watch, frames };
                if (dhcpMonitor is not null) prerequisites.Add(dhcpMonitor);
                Task first = await Task.WhenAny(prerequisites).ConfigureAwait(false);
                if (first != gateWait)
                {
                    // Cancellation and acquisition may race. Observe the waiter
                    // before returning so an acquired permit is always released.
                    gateStop.Cancel();
                    try { await gateWait.ConfigureAwait(false); acquired = true; }
                    catch (OperationCanceledException) when (gateWait.IsCanceled) { }
                    RequireTapWatch(watch, stop, authorize);
                    RequireTapTaskRunning(frames, "tap_frames_stopped_before_ready");
                    if (dhcpMonitor is not null) RequireTapTaskRunning(dhcpMonitor, "tap_dhcp_monitor_stopped_before_ready");
                    stop.ThrowIfCancellationRequested();
                    throw new InvalidDataException("tap_prerequisite_stopped_before_ready");
                }
                await gateWait.ConfigureAwait(false);
                acquired = true;
            }
            publishTransport();
            RequireTapWatch(watch, stop, authorize);
            RequireTapTaskRunning(frames, "tap_frames_stopped_before_ready");
            if (dhcpMonitor is not null) RequireTapTaskRunning(dhcpMonitor, "tap_dhcp_monitor_stopped_before_ready");
            if (useDhcp && (leaseAttributed is null || !leaseAttributed()))
                throw new InvalidDataException("tap_dhcp_attribution_unavailable");
            publishReady();
        }
        finally { if (acquired) observationGate.Release(); }
    }

    internal static void RequireEmptyTapJournal(ITapDhcpJournal journal)
    {
        if (journal.Read() is not null) throw new InvalidDataException("tap_dhcp_previous_journal_unresolved");
    }

    internal static async Task<T> ConnectAfterTapJournalCheckAsync<T>(ITapDhcpJournal journal, Func<Task<T>> connect)
    {
        RequireEmptyTapJournal(journal);
        return await connect().ConfigureAwait(false);
    }

    private static TapDhcpProtectedJournal OpenEmptyTapJournal(Guid interfaceId)
    {
        TapDhcpProtectedJournal? journal = null;
        try
        {
            journal = new TapDhcpProtectedJournal(L3ActiveProfiles.DirectoryPath, interfaceId);
            RequireEmptyTapJournal(journal);
            return journal;
        }
        catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            journal?.Dispose();
            throw new TapDhcpCleanupException("tap_dhcp_recovery_required", error);
        }
    }

    // Only usable before any media-up IOCTL was attempted. No DHCP operation
    // is performed; an exact, protected prepared record and baseline are
    // required before discarding this never-activated intent.
    internal static async Task AbortTapPreparationAsync(ITapDhcpJournal journal, ITapDhcpBackend backend,
        TapWindows6Binding binding, int index, ReadOnlyMemory<byte> session)
    {
        if (session.Length != 16 || session.Span.IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("tap_dhcp_session_invalid");
        var prepared = journal.Read();
        if (prepared is null) return;
        if (prepared.Phase != "prepared" || prepared.Lease is not null || prepared.Binding != binding ||
            prepared.Index != index || prepared.Session != Convert.ToHexString(session.Span) || prepared.Baseline.MediaUp)
            throw new InvalidDataException("tap_dhcp_preparation_ambiguous");
        var observed = await Task.Run(() => backend.Capture(binding, index)).WaitAsync(TimeSpan.FromSeconds(8)).ConfigureAwait(false);
        if (observed.MediaUp || System.Text.Json.JsonSerializer.Serialize(observed) != System.Text.Json.JsonSerializer.Serialize(prepared.Baseline) ||
            System.Text.Json.JsonSerializer.Serialize(journal.Read()) != System.Text.Json.JsonSerializer.Serialize(prepared))
            throw new InvalidDataException("tap_dhcp_preparation_changed");
        journal.Clear();
    }
    internal sealed class BoundTransport(IActiveTransport transport, FrameBridgeBinding binding) : IBoundTlsAdmission
    {
        private long bytesRead, bytesWritten;

        // Count complete Ethernet payloads returned by the authenticated
        // transport. These counters do not attest delivery at the remote LAN.
        internal VpnSessionObservation? ObserveStatic(TapWindows6Binding tap, string profileId,
            Func<TapWindows6Binding, (uint Index, string Address)?> readInterface)
        {
            long tx = Interlocked.Read(ref bytesWritten), rx = Interlocked.Read(ref bytesRead);
            if (tx <= 0 || rx <= 0) return null;
            if (tap.InterfaceId.ToString("N") != Binding.Instance ||
                !Admission.MatchesAccess(Binding.Organization, Binding.Hub, Admission.Port, Admission.Vlan,
                    Convert.FromHexString(tap.MacHex)))
                throw new AuthenticationException("Carte statique différente de la session Ethernet");
            _ = Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            if (readInterface(tap) is not { } address) return null;
            var sample = ActiveSessionEvidence.Capture(VpnProtocols.Kermaria, Kind, profileId, Binding.Organization, Binding.Hub,
                address.Index, address.Address, [], "TAP_STATIC_TLS_FRAME_IO",
                expires: ActiveSessionEvidence.AdmissionExpiry(Admission), revision: ActiveSessionEvidence.AdmissionRevision(Admission));
            if (!Guid.TryParse(sample.InterfaceId, out var guid) || guid != tap.InterfaceId)
                throw new AuthenticationException("Identité de la carte TAP modifiée");
            return sample with { TxBytes = (ulong)tx, RxBytes = (ulong)rx };
        }

        internal VpnSessionObservation? ObserveDhcp(TapDhcpLeaseLifecycle dhcp, string profileId)
        {
            long tx = Interlocked.Read(ref bytesWritten), rx = Interlocked.Read(ref bytesRead);
            if (tx <= 0 || rx <= 0) return null;
            var lease = dhcp.ReadAttributedLease(Admission.SessionId.Span);
            if (lease is null) return null;
            if (lease.InterfaceId.ToString("N") != Binding.Instance ||
                !Admission.MatchesAccess(Binding.Organization, Binding.Hub, Admission.Port, Admission.Vlan,
                    Convert.FromHexString(lease.Mac)))
                throw new AuthenticationException("État DHCP différent de la session Ethernet");
            _ = Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            uint index = checked((uint)lease.Index);
            var routes = lease.Routes.Where(route => !route.Destination.Contains(':')).Select(route =>
            {
                var mask = IPAddress.Parse(route.Mask).GetAddressBytes();
                int prefix = System.Numerics.BitOperations.PopCount(System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(mask));
                return new VpnRouteObservation($"{route.Destination}/{prefix}", route.NextHop, index);
            }).ToArray();
            return new(VpnProtocols.Kermaria, Kind, profileId, Binding.Organization, Binding.Hub, index,
                lease.InterfaceId.ToString(), lease.Address, [], routes, lease.Dns, (ulong)tx, (ulong)rx, null,
                ActiveSessionEvidence.AdmissionExpiry(Admission), ActiveSessionEvidence.AdmissionRevision(Admission),
                "TAP_DHCP_TLS_FRAME_IO");
        }

        public QuicAdmissionV3Lab Admission => transport.Admission;
        public FrameBridgeBinding Binding { get; } = binding with { Session = Convert.ToHexString(transport.Admission.SessionId.Span) };
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            try
            {
                var frame = await transport.ReadAsync(token) ?? throw new PasswordReconnectTransportClosedException();
                Interlocked.Add(ref bytesRead, frame.Length);
                return frame;
            }
            catch (EndOfStreamException error) { throw new PasswordReconnectTransportClosedException(error); }
            catch (IOException error) when (error.InnerException is SocketException socket && PasswordReconnectIntent.SocketFailure(socket))
            { throw new PasswordReconnectTransportClosedException(error); }
            catch (SocketException error) when (PasswordReconnectIntent.SocketFailure(error))
            { throw new PasswordReconnectTransportClosedException(error); }
        }
        public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            try
            {
                await transport.WriteAsync(frame, token);
                Interlocked.Add(ref bytesWritten, frame.Length);
            }
            catch (IOException error) when (error.InnerException is SocketException socket && PasswordReconnectIntent.SocketFailure(socket))
            { throw new PasswordReconnectTransportClosedException(error); }
            catch (SocketException error) when (PasswordReconnectIntent.SocketFailure(error))
            { throw new PasswordReconnectTransportClosedException(error); }
        }
        public ValueTask DisposeAsync() => transport.DisposeAsync();
        internal Task Revalidate(CandidateVpnRevocation? fresh, CancellationToken stop) => L3ActiveSession.RevalidateTransportAsync(transport, fresh, stop);
        internal string Kind => transport.Kind;
    }

    // Preserve the entry point used by already-built native TLS qualification tools.
    internal static Task RunAsync(L3ActiveProfile p, Guid interfaceId, DirectoryCredential? credentials,
        X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation? fresh,
        IPAddress local, HttpConnectProxy? proxy, VerifiedLabL3Authorization? labAuthorization,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop, Action? reconnectAuthorization = null) =>
        RunObservedAsync(p, interfaceId, credentials, root, client, fresh, local, proxy, labAuthorization,
            ready, transportStatus, stop, reconnectAuthorization, null);

    internal static async Task RunObservedAsync(L3ActiveProfile p, Guid interfaceId, DirectoryCredential? credentials,
        X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation? fresh,
        IPAddress local, HttpConnectProxy? proxy, VerifiedLabL3Authorization? labAuthorization,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop, Action? reconnectAuthorization,
        Action<VpnSessionObservation>? observe)
    {
        if (interfaceId == Guid.Empty || (p.WssEndpoint is not null && p.Authentication is not ("DirectoryPassword" or "CommercialCertificate")) ||
            p.NetworkAccessEndpoint is not null ||
            p.DnsServers is { Length: > 0 })
            throw new InvalidDataException("Configuration Ethernet incompatible avec cette session");
        var endpoints = ActiveTlsSelection.ProfileEndpoints(p);
        IPAddress physicalBinding = local;
        async Task<IActiveTransport> ConnectPath(ActiveTlsPath path, Uri? wss, CancellationToken token)
        {
            var source = p.AutomaticTransportBinding
                ? (credentials is not null ? PasswordReconnectIntent.ResolvePhysical(() => ActiveTransportBinding.Resolve(p, path.Physical.Address, path.Physical.Port)) :
                    ActiveTransportBinding.Resolve(p, path.Physical.Address, path.Physical.Port))
                : local;
            IActiveTransport selected = wss is null
                ? await TlsTransportActive.ConnectAsync(new IPEndPoint(source, 0), path.Target, p.ServerName,
                    root, client, p.Organization, p.Hub, fresh, token, labAuthorization, path.Proxy,
                    path.EffectiveServerPin(p), credentials, 2, p.Authentication == "CommercialCertificate",
                    path.AdditionalServerCertificateSha256)
                : await WssDataTransport.ConnectViaAsync(wss, new IPEndPoint(source, 0), path, p, root, client,
                    fresh!, credentials, 2, labAuthorization, token);
            physicalBinding = source;
            return selected;
        }
        Task<IActiveTransport> Connect(CancellationToken cancellation) =>
            WssDataTransport.SelectAsync(p, fresh, proxy,
                (path, token) => ConnectPath(path, null, token),
                (uri, path, token) => ConnectPath(path, uri, token), cancellation);

        async Task Watch(BoundTransport transport, CancellationToken cancellation)
        {
            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
                if (!ActiveTransportBinding.IsAssigned(physicalBinding, p.AdapterName))
                    throw new PasswordReconnectPhysicalLossObservedException();
                _ = transport.Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
                await transport.Revalidate(fresh, cancellation);
                if (L3ActiveSession.RequirePolicyService) await InstalledPolicy.Require(p, cancellation);
                await Task.Delay(TimeSpan.FromSeconds(5), cancellation);
            }
        }

        var tap = TapWindows6NativeDevice.Discover().SingleOrDefault(a => a.InterfaceGuid == interfaceId);
        if (p.EthernetDhcp)
        {
            var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
                Guid.TryParse(n.Id, out var id) && id == interfaceId);
            if (tap is null || adapter is null ||
                !string.Equals(adapter.Name, p.AdapterName, StringComparison.OrdinalIgnoreCase) ||
                adapter.GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled != true ||
                !ActiveTransportBinding.IsAssigned(local, adapter.Name))
                throw new InvalidDataException("Le profil exige le TAP indiqué, DHCP et une interface physique distincte.");
        }
        if (tap is not null)
        {
            await RunTapAsync(p.Hub, p, tap.Binding, Connect, Watch, ready, transportStatus,
                () => !ActiveTransportBinding.IsAssigned(physicalBinding, p.AdapterName), stop, reconnectAuthorization, observe);
            return;
        }

        var miniport = PilotMiniports.Discover().SingleOrDefault(a => a.InterfaceGuid == interfaceId)
            ?? throw new InvalidDataException("Adaptateur Ethernet Kermaria installé introuvable");
        if (!string.Equals(miniport.MacHex, p.LocalMac, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("MAC de l’adaptateur différente du profil autorisé");
        var profile = new AuthorizedSessionProfileLab(miniport.Luid, Convert.FromHexString(miniport.InstanceHex),
            Convert.FromHexString(miniport.MacHex), p.Organization, p.Hub, p.Port, p.Vlan);
        var first = new IPEndPoint(IPAddress.Parse(endpoints[0].Address), endpoints[0].Port);
        // The options object supplies only the requested scope/binding to the
        // common lease lifecycle. The connector below uses the actual optional
        // client certificate and never calls the legacy QUIC connector.
        var options = new QuicTransportOptionsLab(new IPEndPoint(local, 0), first, p.ServerName, root, client!,
            new FrameBridgeBinding(miniport.InstanceHex, p.Organization, p.Hub, "pending", 1),
            Scope: TransportScopeLab.Production, DriverIdentity: DriverControlIdentityLab.Production);
        try
        {
            await SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => new SessionControlLab(DriverControlLab.Open(DriverControlIdentityLab.Production)),
                async (requested, cancellation) => new BoundTransport(await Connect(cancellation), requested.Binding), stop,
                verifyAdmission: (transport, expected, identity, requested) => {
                    if (transport is not BoundTransport bound || !bound.Admission.Matches(expected, identity) ||
                        bound.Admission.Revision != p.Revision || bound.Binding.Instance != requested.Instance ||
                        bound.Binding.Generation != requested.Generation)
                        throw new AuthenticationException("Admission Ethernet incohérente");
                    return bound.Binding;
                },
                kernelReadiness: new ActiveTrialReadinessGateLab(), recoveryFence: new KernelRecoveryFenceTrialLab(),
                requireReadinessCapability: true,
                runFrames: async (control, identity, binding, transport, lease, cancellation) => {
                    var bound = (BoundTransport)transport;
                    if (control is not IReadinessSessionControlLab readiness) throw new InvalidDataException("Contrôle KVD2 indisponible");
                    using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                    Task watch = Watch(bound, linked.Token);
                    Task frames = SessionOrchestratorLab.RunReadinessFramesAsync(control, readiness, identity, binding, lease, bound,
                        linked.Token, () => bound.Admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl),
                        accepted: _ => { transportStatus?.Invoke(bound.Kind); ready(true); });
                    try { await await Task.WhenAny(frames, watch); }
                    finally {
                        linked.Cancel();
                        try { ready(false); } finally { transportStatus?.Invoke(null); }
                        try { await Task.WhenAll(frames, watch); } catch { }
                    }
                });
        }
        catch (ReadinessDrainPendingException pending)
        {
            // Retain TLS certificates until all synchronous IOCTLs have drained.
            try { await pending.Completion; } catch { }
            throw;
        }
    }

    internal static async Task RunDirectTapAsync(string hub, TapWindows6Binding tap,
        IActiveTransport transport, Action<bool> ready, Action<string?> transportStatus, CancellationToken stop,
        Action<VpnSessionObservation> observe)
    {
        await using var device = TapWindows6NativeDevice.OpenApproved(tap);
        await RunTapFramesAsync(hub, null, tap, device, transport, async (bound, cancellation) =>
        {
            while (true)
            {
                await bound.Revalidate(null, cancellation);
                await Task.Delay(TimeSpan.FromSeconds(5), cancellation);
            }
        }, ready, transportStatus, stop, observe: observe);
    }

    private static async Task RunTapAsync(string hub, L3ActiveProfile? profile, TapWindows6Binding tap,
        Func<CancellationToken, Task<IActiveTransport>> connect, Func<BoundTransport, CancellationToken, Task> watchTransport,
        Action<bool> ready, Action<string?>? transportStatus, Func<bool> physicalUnavailable, CancellationToken stop,
        Action? reconnectAuthorization, Action<VpnSessionObservation>? observe)
    {
        if (profile is not null && !string.Equals(tap.MacHex, profile.LocalMac, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("MAC de l’adaptateur TAP différente du profil autorisé");
        // Reserve the selected TAP handle before dialing. Keep media down
        // until the TLS peer confirms the signed access binding.
        var device = TapWindows6NativeDevice.OpenApproved(tap);
        IActiveTransport? connected = null;
        await PasswordReconnectEthernetLifetime.RunAsync(async () =>
        {
            // Hold the per-adapter journal reservation from before admission
            // through media teardown, including profiles that do not use DHCP.
            using var journal = OpenEmptyTapJournal(tap.InterfaceId);
            connected = await ConnectAfterTapJournalCheckAsync(journal, () => connect(stop));
            await RunTapFramesAsync(hub, profile, tap, device, connected, watchTransport, ready, transportStatus, stop, reconnectAuthorization, physicalUnavailable, journal, observe);
        }, () => connected is null ? ValueTask.CompletedTask : connected.DisposeAsync(), device.DisposeAsync, physicalUnavailable, stop);
    }

    internal static string? StaticTapAddress(IEnumerable<(IPAddress Address, PrefixOrigin Origin)> unicast)
    {
        var addresses = unicast.Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork).Take(2).ToArray();
        if (addresses.Length != 1 || addresses[0].Origin != PrefixOrigin.Manual) return null;
        var address = addresses[0].Address;
        var bytes = address.GetAddressBytes();
        return bytes[0] is > 0 and < 224 and not 127 && !(bytes[0] == 169 && bytes[1] == 254) ? address.ToString() : null;
    }

    private static (uint Index, string Address)? ReadStaticTap(TapWindows6Binding tap)
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
            Guid.TryParse(n.Id, out var guid) && guid == tap.InterfaceId);
        if (adapter is null || adapter.OperationalStatus != OperationalStatus.Up ||
            !string.Equals(Convert.ToHexString(adapter.GetPhysicalAddress().GetAddressBytes()), tap.MacHex, StringComparison.OrdinalIgnoreCase))
            return null;
        var properties = adapter.GetIPProperties();
        if (properties.GetIPv4Properties() is not { Index: > 0, IsDhcpEnabled: false } ipv4) return null;
        string? address = StaticTapAddress(properties.UnicastAddresses.Select(a => (a.Address, a.PrefixOrigin)));
        return address is null ? null : ((uint)ipv4.Index, address);
    }

    private static async Task RunTapFramesAsync(string hub, L3ActiveProfile? profile, TapWindows6Binding tap,
        TapWindows6NativeDevice device, IActiveTransport connected, Func<BoundTransport, CancellationToken, Task> watchTransport,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop, Action? reconnectAuthorization = null,
        Func<bool>? physicalUnavailable = null, TapDhcpProtectedJournal? reservedJournal = null,
        Action<VpnSessionObservation>? observe = null)
    {
        byte[] mac = Convert.FromHexString(tap.MacHex);
        string organization = profile?.Organization ?? connected.Admission.Organization;
        var binding = new FrameBridgeBinding(tap.InterfaceId.ToString("N"), organization, hub, "pending", 1);
        var transport = new BoundTransport(connected, binding);
        var admission = transport.Admission;
        RequireTapAdmission(admission, profile, organization, hub, mac);

        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        using var physicalLifetime = new CancellationTokenSource();
        using var dhcpObservationGate = new SemaphoreSlim(1, 1);
        bool Authorized()
        {
            lifetime.Token.ThrowIfCancellationRequested();
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            return true;
        }
        Task watch = watchTransport(transport, lifetime.Token);
        Task? frames = null;
        Task? tapMonitor = null;
        Task? physicalWatch = physicalUnavailable is null ? null : WatchPhysicalBindingAsync(physicalUnavailable, physicalLifetime.Token, TimeSpan.FromMilliseconds(250));
        Task activationWatch = FirstWatchAsync(watch, physicalWatch);
        Task watchCancellation = CancelOnWatchTermination(activationWatch, lifetime);
        TapDhcpLeaseLifecycle? dhcp = null;
        TapDhcpProtectedJournal? tapJournal = null;
        ITapDhcpJournal? preparedJournal = null;
        ITapDhcpBackend? dhcpBackend = null;
        int dhcpIndex = 0;
        bool dhcpStarted = false, mediaRaised = false, mediaAttempted = false;
        var failures = new FrameBridgeFailures();
        try
        {
            _ = Authorized();
            RequireTapWatch(activationWatch, lifetime.Token, reconnectAuthorization);
            try
            {
                tapJournal = reservedJournal ?? new TapDhcpProtectedJournal(L3ActiveProfiles.DirectoryPath, tap.InterfaceId);
                RequireEmptyTapJournal(tapJournal);
            }
            catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            { throw new TapDhcpCleanupException("tap_dhcp_recovery_required", error); }
            bool useDhcp = profile?.EthernetDhcp ?? NetworkInterface.GetAllNetworkInterfaces()
                .Single(n => Guid.TryParse(n.Id, out var id) && id == tap.InterfaceId)
                .GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled == true;
            if (useDhcp)
            {
                var adapter = TapWindows6NativeDevice.Discover().Single(item => item.InterfaceGuid == tap.InterfaceId && item.Binding == tap);
                dhcpIndex = adapter.InterfaceIndex;
                dhcpBackend = new TapDhcpWindowsBackend();
                preparedJournal = tapJournal;
                dhcp = new TapDhcpLeaseLifecycle(dhcpBackend, tapJournal);
                tapJournal = null; // DHCP lifecycle owns the exclusive journal lock.
                try { await AwaitTapPreparationAsync(activationWatch, dhcp.BeginAsync(tap, adapter.InterfaceIndex, admission.SessionId, DateTimeOffset.UtcNow, lifetime.Token), lifetime).ConfigureAwait(false); }
                catch (InvalidDataException error) when (error.Message is "tap_dhcp_previous_journal_unresolved" or "tap_dhcp_journal_invalid")
                { throw new TapDhcpCleanupException("tap_dhcp_recovery_required", error); }
                catch (InvalidDataException error)
                { throw new TapDhcpCleanupException("tap_dhcp_preflight_refused", error); }
                dhcpStarted = true;
            }
            RequireTapWatch(activationWatch, lifetime.Token, reconnectAuthorization);
            mediaAttempted = true;
            device.SetMediaConnected(true);
            mediaRaised = true;
            RequireTapWatch(activationWatch, lifetime.Token, reconnectAuthorization);
            async Task MonitorDhcp()
            {
                while (true)
                {
                    await Task.Delay(250, lifetime.Token).ConfigureAwait(false);
                    await dhcpObservationGate.WaitAsync(lifetime.Token).ConfigureAwait(false);
                    try
                    {
                        await dhcp!.ObserveAsync(DateTimeOffset.UtcNow, lifetime.Token).ConfigureAwait(false);
                        if (observe is not null && frames is { IsCompleted: false } &&
                            transport.ObserveDhcp(dhcp, profile?.Id ?? "direct-ethernet") is { } sample)
                        {
                            RequireTapWatch(activationWatch, lifetime.Token);
                            observe(sample);
                        }
                    }
                    finally { dhcpObservationGate.Release(); }
                }
            }
            async Task MonitorStaticTap()
            {
                while (true)
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), lifetime.Token).ConfigureAwait(false);
                    if (frames is not { IsCompleted: false }) continue;
                    VpnSessionObservation? sample;
                    try { sample = transport.ObserveStatic(tap, profile?.Id ?? "direct-ethernet", ReadStaticTap); }
                    catch (Exception error) when (error is System.ComponentModel.Win32Exception or IOException or InvalidDataException)
                    {
                        // Transient route observation failures age out in SessionStatus.
                        continue;
                    }
                    if (sample is null) continue;
                    RequireTapWatch(activationWatch, lifetime.Token);
                    observe!(sample);
                }
            }
            if (dhcp is not null) tapMonitor = MonitorDhcp();
            else if (observe is not null) tapMonitor = MonitorStaticTap();
            frames = TapWindows6QuicBridgeLab.RunBoundAsync(transport.Binding, device.Frames, mac, transport,
                Authorized, lifetime.Token);
            await AwaitTapReadinessAsync(frames, activationWatch, tapMonitor,
                dhcp is null ? null : dhcp.WaitForLeaseAttributionAsync,
                dhcp is null ? null : () => dhcp.IsLeaseAttributed,
                () => { _ = Authorized(); reconnectAuthorization?.Invoke(); },
                () => PublishTapReadinessAsync(dhcpObservationGate, dhcp is not null, activationWatch, frames, tapMonitor,
                    dhcp is null ? null : () => dhcp.IsLeaseAttributed,
                    () => { _ = Authorized(); reconnectAuthorization?.Invoke(); },
                    () => transportStatus?.Invoke(transport.Kind), () => ready(true), lifetime.Token), lifetime.Token).ConfigureAwait(false);
            await await Task.WhenAny(new[] { frames, activationWatch, tapMonitor }.Where(task => task is not null).Cast<Task>());
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested && activationWatch.IsFaulted)
        {
            // The watchdog cancelled this local lifetime; retain its actual
            // failure below instead of manufacturing an ambiguous second one.
        }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            bool released = false, mediaDown = false;
            try
            {
                try { lifetime.Cancel(); } catch (Exception error) { failures.Add(error); }
                try { ready(false); } catch (Exception error) { failures.Add(error); }
                try { transportStatus?.Invoke(null); } catch (Exception error) { failures.Add(error); }
                await failures.DrainAsync(new[] { frames, watch, activationWatch, watchCancellation, tapMonitor }.Where(task => task is not null).Cast<Task>().ToArray());
                if (!mediaAttempted && preparedJournal is not null && dhcpBackend is not null)
                {
                    try { await AbortTapPreparationAsync(preparedJournal, dhcpBackend, tap, dhcpIndex, admission.SessionId).ConfigureAwait(false); }
                    catch (Exception error) { failures.Add(new TapDhcpCleanupException("tap_dhcp_recovery_required", error)); }
                }
                else if (dhcpStarted && mediaRaised)
                {
                    try { await dhcp!.CleanupAsync(CancellationToken.None).ConfigureAwait(false); released = true; }
                    catch (Exception error)
                    {
                        failures.Add(TapDhcpCleanupException.From(error));
                    }
                }
                else if (dhcpStarted)
                    failures.Add(new TapDhcpCleanupException("tap_dhcp_recovery_required", new IOException("tap_dhcp_media_transition_uncertain")));
            }
            finally
            {
                try { device.SetMediaConnected(false); mediaDown = true; } catch (Exception error) { failures.Add(error); }
                try
                {
                    if (released && mediaDown)
                    {
                        try { await dhcp!.CompleteAfterMediaDownAsync().ConfigureAwait(false); }
                        catch (Exception error) { failures.Add(TapDhcpCleanupException.From(error)); }
                    }
                }
                finally
                {
                    try { physicalLifetime.Cancel(); } catch (Exception error) { failures.Add(error); }
                    if (physicalWatch is not null) await failures.DrainAsync(physicalWatch);
                    try { dhcp?.Dispose(); } catch (Exception error) { failures.Add(error); }
                    try { tapJournal?.Dispose(); } catch (Exception error) { failures.Add(error); }
                }
            }
        }
        failures.ThrowIfAny();
    }
}
