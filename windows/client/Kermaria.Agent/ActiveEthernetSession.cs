using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// Binds a selected Ethernet access adapter to a commercial TLS admission.
internal static class ActiveEthernetSession
{
    private sealed class BoundTransport(IActiveTransport transport, FrameBridgeBinding binding) : IBoundTlsAdmission
    {
        public QuicAdmissionV3Lab Admission => transport.Admission;
        public FrameBridgeBinding Binding { get; } = binding with { Session = Convert.ToHexString(transport.Admission.SessionId.Span) };
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            try { return await transport.ReadAsync(token) ?? throw new PasswordReconnectTransportClosedException(); }
            catch (EndOfStreamException error) { throw new PasswordReconnectTransportClosedException(error); }
            catch (IOException error) when (error.InnerException is SocketException socket && PasswordReconnectIntent.SocketFailure(socket))
            { throw new PasswordReconnectTransportClosedException(error); }
            catch (SocketException error) when (PasswordReconnectIntent.SocketFailure(error))
            { throw new PasswordReconnectTransportClosedException(error); }
        }
        public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            try { await transport.WriteAsync(frame, token); }
            catch (IOException error) when (error.InnerException is SocketException socket && PasswordReconnectIntent.SocketFailure(socket))
            { throw new PasswordReconnectTransportClosedException(error); }
            catch (SocketException error) when (PasswordReconnectIntent.SocketFailure(error))
            { throw new PasswordReconnectTransportClosedException(error); }
        }
        public ValueTask DisposeAsync() => transport.DisposeAsync();
        internal Task Revalidate(CandidateVpnRevocation? fresh, CancellationToken stop) => L3ActiveSession.RevalidateTransportAsync(transport, fresh, stop);
        internal string Kind => transport.Kind;
    }

    internal static async Task RunAsync(L3ActiveProfile p, Guid interfaceId, DirectoryCredential? credentials,
        X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation? fresh,
        IPAddress local, HttpConnectProxy? proxy, VerifiedLabL3Authorization? labAuthorization,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop)
    {
        if (interfaceId == Guid.Empty || p.WssEndpoint is not null || p.NetworkAccessEndpoint is not null ||
            p.DnsServers is { Length: > 0 })
            throw new InvalidDataException("Configuration Ethernet incompatible avec cette session");
        var endpoints = ActiveTlsSelection.ProfileEndpoints(p);
        IPAddress physicalBinding = local;
        async Task<IActiveTransport> Connect(CancellationToken cancellation) =>
            await ActiveTlsSelection.ConnectViaAsync(endpoints, proxy, async (path, token) =>
            {
                var source = p.AutomaticTransportBinding
                    ? (credentials is not null ? PasswordReconnectIntent.ResolvePhysical(() => ActiveTransportBinding.Resolve(p, path.Physical.Address, path.Physical.Port)) :
                        ActiveTransportBinding.Resolve(p, path.Physical.Address, path.Physical.Port))
                    : local;
                var selected = await TlsTransportActive.ConnectAsync(new IPEndPoint(source, 0), path.Target, p.ServerName,
                    root, client, p.Organization, p.Hub, fresh, token, labAuthorization, path.Proxy,
                    path.EffectiveServerPin(p), credentials, 2, p.Authentication == "CommercialCertificate",
                    path.AdditionalServerCertificateSha256);
                physicalBinding = source;
                return selected;
            }, cancellation);

        async Task Watch(BoundTransport transport, CancellationToken cancellation)
        {
            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
                if (p.AutomaticTransportBinding && !ActiveTransportBinding.IsAssigned(physicalBinding, p.AdapterName))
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
                () => p.AutomaticTransportBinding && !ActiveTransportBinding.IsAssigned(physicalBinding, p.AdapterName), stop);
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
        IActiveTransport transport, Action<bool> ready, Action<string?> transportStatus, CancellationToken stop)
    {
        await using var device = TapWindows6NativeDevice.OpenApproved(tap);
        await RunTapFramesAsync(hub, null, tap, device, transport, async (bound, cancellation) =>
        {
            while (true)
            {
                await bound.Revalidate(null, cancellation);
                await Task.Delay(TimeSpan.FromSeconds(5), cancellation);
            }
        }, ready, transportStatus, stop);
    }

    private static async Task RunTapAsync(string hub, L3ActiveProfile? profile, TapWindows6Binding tap,
        Func<CancellationToken, Task<IActiveTransport>> connect, Func<BoundTransport, CancellationToken, Task> watchTransport,
        Action<bool> ready, Action<string?>? transportStatus, Func<bool> physicalUnavailable, CancellationToken stop)
    {
        if (profile is not null && !string.Equals(tap.MacHex, profile.LocalMac, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException("MAC de l’adaptateur TAP différente du profil autorisé");
        // Reserve the selected TAP handle before dialing. Keep media down
        // until the TLS peer confirms the signed access binding.
        var device = TapWindows6NativeDevice.OpenApproved(tap);
        IActiveTransport? connected = null;
        await PasswordReconnectEthernetLifetime.RunAsync(async () =>
        {
            connected = await connect(stop);
            await RunTapFramesAsync(hub, profile, tap, device, connected, watchTransport, ready, transportStatus, stop);
        }, () => connected is null ? ValueTask.CompletedTask : connected.DisposeAsync(), device.DisposeAsync, physicalUnavailable, stop);
    }

    private static async Task RunTapFramesAsync(string hub, L3ActiveProfile? profile, TapWindows6Binding tap,
        TapWindows6NativeDevice device, IActiveTransport connected, Func<BoundTransport, CancellationToken, Task> watchTransport,
        Action<bool> ready, Action<string?>? transportStatus, CancellationToken stop)
    {
        byte[] mac = Convert.FromHexString(tap.MacHex);
        string organization = profile?.Organization ?? connected.Admission.Organization;
        var binding = new FrameBridgeBinding(tap.InterfaceId.ToString("N"), organization, hub, "pending", 1);
        var transport = new BoundTransport(connected, binding);
        var admission = transport.Admission;
        if ((profile is not null && admission.Revision != profile.Revision) ||
            !admission.MatchesAccess(organization, hub, profile?.Port ?? admission.Port, profile?.Vlan ?? admission.Vlan, mac))
            throw new AuthenticationException("Admission TAP incohérente");

        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        bool Authorized()
        {
            lifetime.Token.ThrowIfCancellationRequested();
            _ = admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl);
            return true;
        }
        Task watch = watchTransport(transport, lifetime.Token);
        Task? frames = null;
        Task? dhcpMonitor = null;
        TapDhcpLeaseLifecycle? dhcp = null;
        bool dhcpStarted = false, mediaRaised = false;
        var failures = new FrameBridgeFailures();
        try
        {
            _ = Authorized();
            if (watch.IsCompleted) await watch;
            bool useDhcp = profile?.EthernetDhcp ?? NetworkInterface.GetAllNetworkInterfaces()
                .Single(n => Guid.TryParse(n.Id, out var id) && id == tap.InterfaceId)
                .GetIPProperties().GetIPv4Properties()?.IsDhcpEnabled == true;
            if (useDhcp)
            {
                var adapter = TapWindows6NativeDevice.Discover().Single(item => item.InterfaceGuid == tap.InterfaceId && item.Binding == tap);
                dhcp = new TapDhcpLeaseLifecycle(new TapDhcpWindowsBackend(),
                    new TapDhcpProtectedJournal(L3ActiveProfiles.DirectoryPath, tap.InterfaceId));
                try { await dhcp.BeginAsync(tap, adapter.InterfaceIndex, admission.SessionId, DateTimeOffset.UtcNow, lifetime.Token).ConfigureAwait(false); }
                catch (InvalidDataException error) when (error.Message is "tap_dhcp_previous_journal_unresolved" or "tap_dhcp_journal_invalid")
                { throw new TapDhcpCleanupException("tap_dhcp_recovery_required", error); }
                catch (InvalidDataException error)
                { throw new TapDhcpCleanupException("tap_dhcp_preflight_refused", error); }
                dhcpStarted = true;
            }
            lifetime.Token.ThrowIfCancellationRequested();
            device.SetMediaConnected(true);
            mediaRaised = true;
            lifetime.Token.ThrowIfCancellationRequested();
            async Task MonitorDhcp()
            {
                while (true)
                {
                    await Task.Delay(250, lifetime.Token).ConfigureAwait(false);
                    await dhcp!.ObserveAsync(DateTimeOffset.UtcNow, lifetime.Token).ConfigureAwait(false);
                }
            }
            if (dhcp is not null) dhcpMonitor = MonitorDhcp();
            frames = TapWindows6QuicBridgeLab.RunBoundAsync(transport.Binding, device.Frames, mac, transport,
                Authorized, lifetime.Token);
            if (frames.IsCompleted) await frames;
            transportStatus?.Invoke(transport.Kind);
            ready(true);
            await await Task.WhenAny(dhcpMonitor is null ? [frames, watch] : [frames, watch, dhcpMonitor]);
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
                await failures.DrainAsync(new[] { frames, watch, dhcpMonitor }.Where(task => task is not null).Cast<Task>().ToArray());
                if (dhcpStarted && mediaRaised)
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
                finally { try { dhcp?.Dispose(); } catch (Exception error) { failures.Add(error); } }
            }
        }
        failures.ThrowIfAny();
    }
}
