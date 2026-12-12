using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Kermaria.Agent;

internal sealed class TapDhcpCleanupException(string code, Exception inner) : IOException(code, inner)
{
    internal string Code { get; } = code;
    internal static TapDhcpCleanupException From(Exception error) => new(error.Message is
        "tap_dhcp_windows_ipv6_dns_unconfirmed" or "tap_dhcp_windows_routes_unconfirmed" ? error.Message : "tap_dhcp_cleanup_unconfirmed", error);
}
internal sealed record TapDhcpRoute(string Destination, string Mask, string NextHop, uint Protocol);
internal sealed record TapDhcpSnapshot(Guid InterfaceId, string Mac, int Index, bool Dhcp, bool MediaUp,
    string Address, int Prefix, string Origin, string RegistryAddress, string Server, long Obtained, long Expires,
    string[] Dns, TapDhcpRoute[] Routes, string ApipaAddress = "", int ApipaPrefix = 0, string[]? Ipv6LinkLocal = null);
internal sealed record TapDhcpJournal(Guid Generation, string Session, TapWindows6Binding Binding, int Index, long Started,
    string Phase, TapDhcpSnapshot Baseline, TapDhcpSnapshot? Lease);

internal interface ITapDhcpBackend
{
    TapDhcpSnapshot Capture(TapWindows6Binding binding, int index);
    uint Release(TapWindows6Binding binding, int index, TapDhcpSnapshot expected, CancellationToken stop);
}
internal interface ITapDhcpJournal : IDisposable
{
    TapDhcpJournal? Read();
    void Save(TapDhcpJournal value);
    void Clear();
}

// The journal exists before media is raised. A crash or uncertain release
// leaves it in place and blocks reuse; it is never auto-reconciled by guess.
internal sealed class TapDhcpLeaseLifecycle(ITapDhcpBackend backend, ITapDhcpJournal journal, TimeProvider? clock = null) : IDisposable
{
    private static readonly TimeSpan AcquisitionTimeout = TimeSpan.FromSeconds(30);
    // Windows may publish DHCP DNS after the address and routes. This is a
    // bounded quiet period, not proof that DNS cannot change afterwards.
    private static readonly TimeSpan EmptyDnsQuietPeriod = TimeSpan.FromSeconds(2);
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private long? acquisitionStarted, mediaWaitStarted, emptyDnsSince;
    private TapDhcpSnapshot? emptyDnsCandidate;
    private TapDhcpJournal? state;
    private bool observationUncertain;
    private readonly object observationGate = new();
    private readonly HashSet<Task<TapDhcpSnapshot>> outstandingObservations = [];
    private int activeObservations;
    private bool observationsClosed;
    private int leaseAttributed;
    private readonly object attributionGate = new();
    private bool attributionClosed;
    private readonly TaskCompletionSource attributionReady = new(TaskCreationOptions.RunContinuationsAsynchronously);

    // DHCP ownership only: not authorization, traffic or end-to-end reachability.
    // The owner must cancel the wait on revocation, transport failure or stop,
    // and recheck authorization and this property before publishing readiness.
    internal bool IsLeaseAttributed => Volatile.Read(ref leaseAttributed) == 1;

    // Called after ObserveAsync under the TAP owner's observation gate. Only
    // the same session may report an owned lease, never the prepared baseline.
    internal TapDhcpSnapshot? ReadAttributedLease(ReadOnlySpan<byte> admittedSession)
    {
        if (!IsLeaseAttributed || state is not { Phase: "owned", Lease: { } lease } current)
            return null;
        if (current.Session != Convert.ToHexString(admittedSession))
            throw new InvalidDataException("tap_dhcp_session_changed");
        return lease with { Dns = EffectiveIpv4Dns(lease.Dns), Routes = [.. lease.Routes],
            Ipv6LinkLocal = lease.Ipv6LinkLocal?.ToArray() };
    }

    internal async Task WaitForLeaseAttributionAsync(CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        await attributionReady.Task.WaitAsync(stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        if (!IsLeaseAttributed) throw new InvalidDataException("tap_dhcp_attribution_unavailable");
    }

    private void CloseAttribution()
    {
        lock (attributionGate)
        {
            attributionClosed = true;
            Volatile.Write(ref leaseAttributed, 0);
            attributionReady.TrySetResult();
        }
    }

    private void PublishAttribution()
    {
        lock (attributionGate)
        {
            if (attributionClosed) return;
            Volatile.Write(ref leaseAttributed, 1);
            attributionReady.TrySetResult();
        }
    }

    private async Task<TapDhcpSnapshot> CaptureAsync(TapWindows6Binding binding, int index, CancellationToken stop)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            // A timed-out observation performs no mutation. It may finish in
            // the background, but it cannot write the journal or release DHCP.
            return await Task.Run(() => backend.Capture(binding, index), CancellationToken.None).WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested)
        { throw new TimeoutException("tap_dhcp_observation_timeout", error); }
    }

    // Task.Run cannot cancel a Windows capture. Retain every abandoned read
    // until it has finished and its result has been checked under this gate.
    private async Task<TapDhcpSnapshot> CaptureObservationAsync(TapDhcpJournal current, CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(TimeSpan.FromSeconds(8));
        Task<TapDhcpSnapshot> capture = Task.Run(() => backend.Capture(current.Binding, current.Index), CancellationToken.None);
        lock (observationGate) outstandingObservations.Add(capture);
        try
        {
            var snapshot = await capture.WaitAsync(limit.Token).ConfigureAwait(false);
            // Validate an owned snapshot even when cancellation races the
            // completion. A discarded divergent result is still uncertainty.
            if (current.Lease is not null) RequireUnchangedObservation(current, snapshot);
            stop.ThrowIfCancellationRequested();
            lock (observationGate) outstandingObservations.Remove(capture);
            return snapshot;
        }
        catch (OperationCanceledException error)
        {
            _ = capture.ContinueWith(completed => FinishAbandonedObservation(current, completed), CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (!stop.IsCancellationRequested) throw new TimeoutException("tap_dhcp_observation_timeout", error);
            throw;
        }
        catch
        {
            lock (observationGate)
            {
                MarkObservationUncertain();
                outstandingObservations.Remove(capture);
            }
            throw;
        }
    }

    private void RequireUnchangedObservation(TapDhcpJournal current, TapDhcpSnapshot snapshot)
    {
        RequireIdentity(snapshot, current.Binding, current.Index);
        if (current.Lease is null)
        {
            if (!CleanAddressing(snapshot) || !OnlySafeBaselineRoutes(snapshot))
                throw new InvalidDataException("tap_dhcp_unattributed_lease");
            return;
        }
        if (!SameLease(current.Lease, snapshot)) throw new InvalidDataException("tap_dhcp_lease_changed");
        RequireLease(snapshot, current.Started, time.GetUtcNow().ToUnixTimeSeconds());
    }

    private void MarkObservationUncertain()
    {
        Volatile.Write(ref observationUncertain, true);
        CloseAttribution();
    }

    private void FinishAbandonedObservation(TapDhcpJournal current, Task<TapDhcpSnapshot> capture)
    {
        lock (observationGate)
        {
            try { RequireUnchangedObservation(current, capture.GetAwaiter().GetResult()); }
            catch { MarkObservationUncertain(); }
            finally { outstandingObservations.Remove(capture); }
        }
    }

    private async Task DrainObservationsAsync(CancellationToken stop)
    {
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        try
        {
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                lock (observationGate)
                {
                    if (Volatile.Read(ref observationUncertain)) throw new InvalidDataException("tap_dhcp_observation_unconfirmed");
                    if (outstandingObservations.Count == 0 && activeObservations == 0) return;
                }
                if (System.Diagnostics.Stopwatch.GetElapsedTime(start) >= TimeSpan.FromSeconds(1))
                {
                    lock (observationGate) if (outstandingObservations.Count != 0 || activeObservations != 0) MarkObservationUncertain();
                    throw new InvalidDataException("tap_dhcp_observation_unconfirmed");
                }
                await Task.Delay(TimeSpan.FromMilliseconds(10), stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            lock (observationGate) if (outstandingObservations.Count != 0 || activeObservations != 0) MarkObservationUncertain();
            throw;
        }
    }

    internal async Task BeginAsync(TapWindows6Binding binding, int index, ReadOnlyMemory<byte> admittedSession, DateTimeOffset now, CancellationToken stop)
    {
        binding.Validate();
        if (admittedSession.Length != 16 || admittedSession.Span.IndexOfAnyExcept((byte)0) < 0) throw new InvalidDataException("tap_dhcp_session_invalid");
        if (index <= 0 || state is not null || journal.Read() is not null) throw new InvalidDataException("tap_dhcp_previous_journal_unresolved");
        var baseline = await CaptureAsync(binding, index, stop).ConfigureAwait(false);
        stop.ThrowIfCancellationRequested();
        RequireIdentity(baseline, binding, index);
        if (baseline.MediaUp || !CleanAddressing(baseline) || !OnlySafeBaselineRoutes(baseline))
            throw new InvalidDataException("tap_dhcp_existing_configuration");
        state = new(Guid.NewGuid(), Convert.ToHexString(admittedSession.Span), binding, index, now.ToUnixTimeSeconds(), "prepared", baseline, null);
        journal.Save(state);
    }

    internal async Task ObserveAsync(DateTimeOffset now, CancellationToken stop)
    {
        lock (observationGate)
        {
            if (observationsClosed) throw new InvalidDataException("tap_dhcp_observation_unconfirmed");
            activeObservations++;
        }
        try { await ObserveCoreAsync(now, stop).ConfigureAwait(false); }
        catch (InvalidDataException)
        {
            // A later matching state cannot erase a configuration divergence
            // already observed, including before ownership was established.
            MarkObservationUncertain();
            throw;
        }
        finally { lock (observationGate) activeObservations--; }
    }

    private async Task ObserveCoreAsync(DateTimeOffset now, CancellationToken stop)
    {
        var current = state ?? throw new InvalidOperationException("tap_dhcp_not_started");
        if (current.Lease is not null)
        {
            // Comparison detects divergence; it does not establish ownership of
            // a renewed lease, gateway or IPv6 configuration. Those remain
            // unsupported until attribution can be proved.
            if (Volatile.Read(ref observationUncertain)) throw new InvalidDataException("tap_dhcp_observation_unconfirmed");
            try
            {
                var owned = await CaptureObservationAsync(current, stop).ConfigureAwait(false);
                stop.ThrowIfCancellationRequested();
                RequireIdentity(owned, current.Binding, current.Index);
                if (!SameLease(current.Lease, owned)) throw new InvalidDataException("tap_dhcp_lease_changed");
                RequireLease(owned, current.Started, time.GetUtcNow().ToUnixTimeSeconds());
                return;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException)
            {
                // A later matching sample cannot prove what changed in between.
                // Keep the durable owned journal and forbid this process from
                // releasing a lease after any uncertain owned observation.
                MarkObservationUncertain();
                throw;
            }
        }
        var observed = await CaptureObservationAsync(current, stop).ConfigureAwait(false);
        // The capture crosses OS and registry reads and can finish in a later
        // second than the caller's poll. Validate against completion time.
        var observedAt = time.GetUtcNow();
        if (stop.IsCancellationRequested)
        {
            try { RequireUnchangedObservation(current, observed); }
            catch (Exception error) when (error is not OutOfMemoryException and not StackOverflowException) { MarkObservationUncertain(); }
            stop.ThrowIfCancellationRequested();
        }
        RequireIdentity(observed, current.Binding, current.Index);
        if (!observed.MediaUp)
        {
            if (acquisitionStarted is not null) throw new InvalidDataException("tap_dhcp_media_not_ready");
            mediaWaitStarted ??= time.GetTimestamp();
            RequireAcquisitionTime(mediaWaitStarted.Value);
            return;
        }
        acquisitionStarted ??= time.GetTimestamp();
        RequireAcquisitionTime(acquisitionStarted.Value);
        if (CleanAddressing(observed))
        {
            if (emptyDnsCandidate is not null) throw new InvalidDataException("tap_dhcp_lease_changed");
            if (!OnlySafeBaselineRoutes(observed)) throw new InvalidDataException("tap_dhcp_existing_configuration");
            return;
        }
        if (IncompleteLease(observed))
        {
            if (emptyDnsCandidate is not null) throw new InvalidDataException("tap_dhcp_lease_changed");
            if (observed.Address == "" ? !OnlySafeBaselineRoutes(observed) : observed.Routes.Any(route => !SafeRoute(route, observed)))
                throw new InvalidDataException("tap_dhcp_existing_configuration");
            return;
        }
        RequireLease(observed, current.Started, observedAt.ToUnixTimeSeconds());
        if (emptyDnsCandidate is not null && !SameLease(emptyDnsCandidate, observed with { Dns = emptyDnsCandidate.Dns }))
            throw new InvalidDataException("tap_dhcp_lease_changed");
        if (EffectiveIpv4Dns(observed.Dns).Length == 0)
        {
            if (emptyDnsCandidate is null)
            {
                emptyDnsCandidate = observed;
                emptyDnsSince = time.GetTimestamp();
                return;
            }
            if (time.GetElapsedTime(emptyDnsSince!.Value, time.GetTimestamp()) < EmptyDnsQuietPeriod) return;
        }
        var attributed = current with { Phase = "owned", Lease = observed };
        try { journal.Save(attributed); }
        catch
        {
            Volatile.Write(ref observationUncertain, true);
            CloseAttribution();
            throw;
        }
        state = attributed;
        PublishAttribution();
    }

    internal async Task CleanupAsync(CancellationToken stop)
    {
        var current = state ?? throw new InvalidOperationException("tap_dhcp_not_started");
        lock (observationGate) observationsClosed = true;
        CloseAttribution();
        await DrainObservationsAsync(stop).ConfigureAwait(false);
        var durable = journal.Read();
        if (durable is null || JsonSerializer.Serialize(durable) != JsonSerializer.Serialize(current))
            throw new InvalidDataException("tap_dhcp_journal_changed");
        var before = await CaptureAsync(current.Binding, current.Index, stop).ConfigureAwait(false);
        RequireIdentity(before, current.Binding, current.Index);
        if (!before.MediaUp) throw new InvalidDataException("tap_dhcp_media_not_ready");
        if (current.Lease is null)
        {
            if (!CleanAddressing(before) || !OnlySafeBaselineRoutes(before))
                throw new InvalidDataException("tap_dhcp_unattributed_lease");
            state = current with { Phase = "released" };
            journal.Save(state); return;
        }
        if (!SameLease(current.Lease, before)) throw new InvalidDataException("tap_dhcp_lease_changed");
        RequireLease(before, current.Started, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        state = current with { Phase = "release_started" };
        journal.Save(state);
        // WMI can be slow; if its completion is unknown, the durable journal
        // remains and prevents a later session from reusing this adapter.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        uint result = await Task.Run(() => backend.Release(current.Binding, current.Index, before, limit.Token), CancellationToken.None)
            .WaitAsync(limit.Token).ConfigureAwait(false);
        if (result != 0) throw new IOException("tap_dhcp_release_failed");
        var after = await CaptureAsync(current.Binding, current.Index, stop).ConfigureAwait(false);
        RequireIdentity(after, current.Binding, current.Index);
        if (!after.MediaUp || !CleanAddressing(after) || after.Routes.Any(route => LeaseRoute(route, before)))
            throw new IOException("tap_dhcp_release_unconfirmed");
        if (!OnlySafeBaselineRoutes(after) || !ComparableRoutes(after).SequenceEqual(
                before.Routes.Where(route => !LeaseRoute(route, before) && !ApipaRoute(route, before))))
            throw new IOException("tap_dhcp_release_unconfirmed");
        if (!EffectiveIpv4Dns(after.Dns).SequenceEqual(EffectiveIpv4Dns(current.Baseline.Dns)))
            throw new IOException("tap_dhcp_dns_changed");
        state = current with { Phase = "released" };
        journal.Save(state);
    }

    internal async Task CompleteAfterMediaDownAsync()
    {
        var current = state ?? throw new InvalidOperationException("tap_dhcp_not_started");
        if (current.Phase != "released" || JsonSerializer.Serialize(journal.Read()) != JsonSerializer.Serialize(current))
            throw new InvalidDataException("tap_dhcp_release_unconfirmed");
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        TapDhcpSnapshot after;
        do
        {
            after = await CaptureAsync(current.Binding, current.Index, CancellationToken.None).ConfigureAwait(false);
            RequireIdentity(after, current.Binding, current.Index);
            if (!after.MediaUp) break;
            await Task.Delay(100).ConfigureAwait(false);
        } while (DateTimeOffset.UtcNow < deadline);
        if (after.MediaUp || !CleanAddressing(after) || !OnlySafeBaselineRoutes(after) ||
            current.Lease is not null && after.Routes.Any(route => LeaseRoute(route, current.Lease)))
            throw new IOException("tap_dhcp_media_down_unconfirmed");
        if (!ComparableRoutes(after).SequenceEqual(ComparableRoutes(current.Baseline)))
            throw new IOException("tap_dhcp_windows_routes_unconfirmed");
        if (!EffectiveIpv4Dns(after.Dns).SequenceEqual(EffectiveIpv4Dns(current.Baseline.Dns)))
            throw new IOException("tap_dhcp_dns_changed");
        journal.Clear(); state = null;
    }

    public void Dispose()
    {
        CloseAttribution();
        journal.Dispose();
    }
    private void RequireAcquisitionTime(long started)
    {
        if (time.GetElapsedTime(started, time.GetTimestamp()) >= AcquisitionTimeout)
            throw new TimeoutException("tap_dhcp_acquisition_timeout");
    }
    private static bool IncompleteLease(TapDhcpSnapshot value)
    {
        // Only wait on missing or inconsistent pieces. An explicitly static
        // origin remains an immediate refusal; no partial state is owned.
        if (value.Origin is not ("" or "Dhcp")) return false;
        if (value.Address != "" && (!IPAddress.TryParse(value.Address, out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork)) return false;
        if (value.RegistryAddress is not ("" or "0.0.0.0") &&
            (!IPAddress.TryParse(value.RegistryAddress, out var registry) || registry.AddressFamily != AddressFamily.InterNetwork)) return false;
        _ = EffectiveIpv4Dns(value.Dns);
        return value.Address == "" || value.Origin == "" || value.Prefix is < 1 or > 30 || value.RegistryAddress is "" or "0.0.0.0" ||
            value.RegistryAddress != value.Address || value.Server is "" or "0.0.0.0" or "255.255.255.255" ||
            value.Obtained <= 0 || value.Expires <= 0 || value.Expires <= value.Obtained || !HasLeaseRoutes(value);
    }
    private static string[] EffectiveIpv4Dns(string[] dns)
    {
        if (dns is null || dns.Any(value => !IPAddress.TryParse(value, out _)))
            throw new InvalidDataException("tap_dhcp_dns_invalid");
        var addresses = dns.Select(IPAddress.Parse).ToArray();
        if (addresses.Any(address => address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
            throw new InvalidDataException("tap_dhcp_dns_invalid");
        return ManagedNativeDns.ConfiguredIpv4(addresses, routableIpv6: false)
            .Select(address => address.ToString()).ToArray();
    }
    private static bool CleanAddressing(TapDhcpSnapshot s) => s.Address == "" && (s.RegistryAddress is "" or "0.0.0.0") &&
        EffectiveIpv4Dns(s.Dns).Length == 0;
    private static void RequireIdentity(TapDhcpSnapshot s, TapWindows6Binding binding, int index)
    {
        if (s.InterfaceId != binding.InterfaceId || !string.Equals(s.Mac, binding.MacHex, StringComparison.OrdinalIgnoreCase) ||
            s.Index != index || !s.Dhcp) throw new InvalidDataException("tap_dhcp_adapter_changed");
        if (s.Ipv6LinkLocal?.Any(value => !IPAddress.TryParse(value, out var address) ||
                address.AddressFamily != AddressFamily.InterNetworkV6 || !address.IsIPv6LinkLocal) == true)
            throw new InvalidDataException("tap_dhcp_foreign_address_or_gateway");
    }
    internal static bool SameLease(TapDhcpSnapshot a, TapDhcpSnapshot b) =>
        JsonSerializer.Serialize(a with { Dns = EffectiveIpv4Dns(a.Dns) }) == JsonSerializer.Serialize(b with { Dns = EffectiveIpv4Dns(b.Dns) });
    private static void RequireLease(TapDhcpSnapshot s, long started, long now)
    {
        if (!s.MediaUp || !IPAddress.TryParse(s.Address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            s.Prefix is < 1 or > 30 || s.Origin != "Dhcp" || s.RegistryAddress != s.Address ||
            !IPAddress.TryParse(s.Server, out var server) || server.AddressFamily != AddressFamily.InterNetwork ||
            server.Equals(IPAddress.Any) || server.Equals(IPAddress.Broadcast) ||
            s.Obtained < started - 5 || s.Obtained > now || s.Expires <= now || s.Expires <= s.Obtained ||
            !ValidApipa(s) || !HasLeaseRoutes(s) || s.Routes.Any(route => !SafeRoute(route, s)))
            throw new InvalidDataException("tap_dhcp_lease_not_attributed");
        _ = EffectiveIpv4Dns(s.Dns);
    }
    private static bool OnlySafeBaselineRoutes(TapDhcpSnapshot snapshot) => ValidApipa(snapshot) && snapshot.Routes.All(route =>
        WindowsV6Route(route, snapshot) || ApipaRoute(route, snapshot) || route.Protocol == 2 && route.NextHop == "0.0.0.0" &&
         route is { Destination: "224.0.0.0", Mask: "240.0.0.0" } or { Destination: "255.255.255.255", Mask: "255.255.255.255" });
    private static bool SafeRoute(TapDhcpRoute route, TapDhcpSnapshot s) => WindowsV6Route(route, s) ||
        route.Protocol == 2 && route.NextHop == "0.0.0.0" && (LeaseRoute(route, s) || ApipaRoute(route, s) ||
            route is { Destination: "224.0.0.0", Mask: "240.0.0.0" } or { Destination: "255.255.255.255", Mask: "255.255.255.255" });
    private static bool ValidApipa(TapDhcpSnapshot snapshot) => snapshot.ApipaAddress == "" ? snapshot.ApipaPrefix == 0 :
        snapshot.ApipaPrefix == 16 && IPAddress.TryParse(snapshot.ApipaAddress, out var ip) &&
        ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] == 169 && ip.GetAddressBytes()[1] == 254 &&
        ip.GetAddressBytes()[2] is > 0 and < 255 &&
        ip.ToString() == snapshot.ApipaAddress;
    private static bool ApipaRoute(TapDhcpRoute route, TapDhcpSnapshot snapshot) =>
        snapshot.ApipaAddress != "" && ValidApipa(snapshot) && route.Protocol == 2 && route.NextHop == "0.0.0.0" &&
        (route is { Destination: "169.254.0.0", Mask: "255.255.0.0" } or { Destination: "169.254.255.255", Mask: "255.255.255.255" } ||
         route.Destination == snapshot.ApipaAddress && route.Mask == "255.255.255.255");
    private static IEnumerable<TapDhcpRoute> ComparableRoutes(TapDhcpSnapshot snapshot) =>
        snapshot.Routes.Where(route => !ApipaRoute(route, snapshot));
    private static bool WindowsV6Route(TapDhcpRoute route, TapDhcpSnapshot snapshot)
    {
        if (route.Protocol != 2 || !IPAddress.TryParse(route.Destination, out var address) ||
            address.AddressFamily != AddressFamily.InterNetworkV6 ||
            !IPAddress.TryParse(route.NextHop, out var hop) || !hop.Equals(IPAddress.IPv6Any)) return false;
        if (address.Equals(IPAddress.Parse("ff00::"))) return route.Mask is "" or "255.0.0.0";
        if (!address.IsIPv6LinkLocal || route.Mask != "") return false;
        var local = snapshot.Ipv6LinkLocal ?? [];
        if (local.Length == 0 || local.Any(value => !IPAddress.TryParse(value, out var ip) || !ip.IsIPv6LinkLocal)) return false;
        return address.Equals(IPAddress.Parse("fe80::")) || local.Any(value =>
            IPAddress.Parse(value).GetAddressBytes().AsSpan().SequenceEqual(address.GetAddressBytes()));
    }
    private static bool LeaseRoute(TapDhcpRoute route, TapDhcpSnapshot s)
    {
        if (!IPAddress.TryParse(s.Address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || s.Prefix is < 1 or > 30 ||
            !IPAddress.TryParse(route.Destination, out var dest) || dest.AddressFamily != AddressFamily.InterNetwork ||
            !IPAddress.TryParse(route.Mask, out var mask) || mask.AddressFamily != AddressFamily.InterNetwork) return false;
        uint address = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        uint networkMask = uint.MaxValue << (32 - s.Prefix);
        uint destination = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(dest.GetAddressBytes());
        uint routeMask = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(mask.GetAddressBytes());
        return (destination == (address & networkMask) && routeMask == networkMask) ||
            ((destination == address || destination == (address | ~networkMask)) && routeMask == uint.MaxValue);
    }
    private static bool HasLeaseRoutes(TapDhcpSnapshot snapshot) => snapshot.Routes
        .Where(route => route.Protocol == 2 && route.NextHop == "0.0.0.0" && LeaseRoute(route, snapshot))
        .Select(route => (route.Destination, route.Mask)).Distinct().Count() == 3;
}
