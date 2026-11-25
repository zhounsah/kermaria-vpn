using System.Net;

namespace Kermaria.TcpIngress;

/// <summary>Relay supervised by independently polled admission observations.</summary>
public sealed class AdmissionIngress
{
    private readonly Ingress ingress;
    private readonly Func<CancellationToken, Task<Readiness?>>[] probes;
    private readonly Readiness?[] readiness;
    private readonly TimeProvider clock;
    private readonly TimeSpan probeInterval;
    private readonly TimeSpan probeTimeout;
    private readonly string preferredBackendId;
    private readonly Func<string?>? readPreference;
    private readonly Func<IngressPreferenceSelection?>? readPreferenceState;
    private readonly TimeSpan preferenceMaxAge;
    private sealed record Preference(string Id, ulong? Revision, long ObservedAt);
    private Preference? preference;
    private int running;

    public AdmissionIngress(IngressOptions options, IReadOnlyList<LocalAdmissionSource> localSources,
        IReadOnlyList<RemoteAdmissionSource> remoteSources, string preferredBackendId,
        TimeSpan probeInterval, TimeSpan probeTimeout, TimeProvider? clock = null, Func<string?>? readPreference = null,
        Func<IngressPreferenceSelection?>? readPreferenceState = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(localSources);
        ArgumentNullException.ThrowIfNull(remoteSources);
        ArgumentNullException.ThrowIfNull(options.Backends);
        if (readPreference is not null && readPreferenceState is not null)
            throw new ArgumentException("Only one preference reader may be supplied.");
        if (probeInterval <= TimeSpan.Zero || probeInterval > TimeSpan.FromMinutes(1) ||
            probeTimeout <= TimeSpan.Zero || probeTimeout > TimeSpan.FromSeconds(30) ||
            probeInterval >= options.ReadinessMaxAge || options.ReadinessMaxAge <= TimeSpan.FromSeconds(1))
            throw new ArgumentException("Invalid probe deadlines.");
        this.clock = clock ?? TimeProvider.System;
        this.probeInterval = probeInterval;
        this.probeTimeout = probeTimeout;
        this.preferredBackendId = preferredBackendId;
        this.readPreference = readPreference;
        this.readPreferenceState = readPreferenceState;
        preferenceMaxAge = options.ReadinessMaxAge;
        ingress = new Ingress(options, ReadSnapshot, this.clock);

        if (localSources.Count + remoteSources.Count != options.Backends.Count ||
            localSources.Any(s => s is null || string.IsNullOrWhiteSpace(s.BackendId)) ||
            remoteSources.Any(s => s is null || string.IsNullOrWhiteSpace(s.BackendId) ||
                !AdmissionObservation.IsPolicyExpected(s.Organization, s.PolicyRevision, s.PolicySha256) ||
                s.Expected is null || !s.Expected.IsValid() || s.Client is null) ||
            localSources.Select(s => s.StatusPort).Distinct().Count() != localSources.Count)
            throw new ArgumentException("A distinct observation source is required for each backend.");
        var ids = new HashSet<string>(options.Backends.Select(backend => backend.Id), StringComparer.Ordinal);
        if (!ids.Contains(preferredBackendId) ||
            localSources.Select(s => s.BackendId).Concat(remoteSources.Select(s => s.BackendId)).Any(id => !ids.Remove(id)))
            throw new ArgumentException("Observation sources must match the configured backends.");
        var local = localSources.ToDictionary(s => s.BackendId, StringComparer.Ordinal);
        var remote = remoteSources.ToDictionary(s => s.BackendId, StringComparer.Ordinal);
        probes = options.Backends.Select<Backend, Func<CancellationToken, Task<Readiness?>>>(backend =>
        {
            if (local.TryGetValue(backend.Id, out var source))
                return new LocalAdmissionProbe(source, backend, this.clock, options.ReadinessMaxAge).ReadAsync;
            var remoteSource = remote[backend.Id];
            return token => RemoteAdmissionEvidence.ReadAsync(remoteSource, backend, this.clock,
                options.ReadinessMaxAge, token);
        }).ToArray();
        readiness = new Readiness?[probes.Length];
    }

    internal SelectionSnapshot ReadSnapshot() => ReadSelection().Snapshot;

    private (SelectionSnapshot Snapshot, ulong? Revision) ReadSelection()
    {
        var observations = new List<Readiness>(readiness.Length);
        for (var index = 0; index < readiness.Length; index++)
        {
            if (Volatile.Read(ref readiness[index]) is { } observation) observations.Add(observation);
        }
        var current = Volatile.Read(ref preference);
        var selected = readPreference is null && readPreferenceState is null ? preferredBackendId :
            current is not null && clock.GetElapsedTime(current.ObservedAt) < preferenceMaxAge ? current.Id : "";
        return (new SelectionSnapshot(selected, observations), selected.Length == 0 ? null : current?.Revision);
    }

    /// <summary>Returns a point-in-time view of TCP routing, not VPN session state.</summary>
    public IngressRoutingObservation ReadRoutingObservation()
    {
        var (selection, revision) = ReadSelection();
        return ingress.ReadRoutingObservation(selection, revision);
    }

    public async Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onListening);
        if (Interlocked.Exchange(ref running, 1) != 0)
            throw new InvalidOperationException("Ingress is already running.");
        try
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var relay = ingress.RunAsync(onListening, stop.Token);
            var tasks = new Task[probes.Length + 1 + (readPreference is null && readPreferenceState is null ? 0 : 1)];
            tasks[0] = relay;
            for (var index = 0; index < probes.Length; index++)
                tasks[index + 1] = PollAsync(index, stop.Token);
            if (readPreference is not null || readPreferenceState is not null)
                tasks[^1] = Task.Run(() => PollPreferenceAsync(stop.Token), CancellationToken.None);
            try
            {
                var first = await Task.WhenAny(tasks).ConfigureAwait(false);
                await first.ConfigureAwait(false);
            }
            finally
            {
                stop.Cancel();
                try { await Task.WhenAll(tasks).ConfigureAwait(false); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            }
        }
        finally
        {
            Array.Clear(readiness);
            Volatile.Write(ref preference, null);
            Volatile.Write(ref running, 0);
        }
    }

    private async Task PollPreferenceAsync(CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                // Timestamp before the read: a delayed read must never refresh stale state.
                var started = clock.GetTimestamp();
                IngressPreferenceSelection? state;
                try { state = readPreferenceState is not null ? readPreferenceState() :
                    readPreference!() is { } id ? new IngressPreferenceSelection(id, null) : null; }
                catch (Exception) { state = null; }
                Volatile.Write(ref preference, string.IsNullOrWhiteSpace(state?.BackendId) ? null :
                    new Preference(state.BackendId, state.Revision, started));
                await Task.Delay(probeInterval, clock, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Volatile.Write(ref preference, null); }
    }

    private async Task PollAsync(int index, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var timeout = new CancellationTokenSource(probeTimeout, clock);
                using var request = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, stop);
                Readiness? result = null;
                try { result = await probes[index](request.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (request.IsCancellationRequested) { }
                Volatile.Write(ref readiness[index], result);
                await Task.Delay(probeInterval, clock, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Volatile.Write(ref readiness[index], null); }
    }
}
