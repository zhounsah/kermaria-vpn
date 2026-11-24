using System.Net;

namespace Kermaria.TcpIngress;

/// <summary>Relay supervised by independently polled admission observations from local VPN engines.</summary>
public sealed class LocalAdmissionIngress
{
    private readonly Ingress ingress;
    private readonly LocalAdmissionProbe[] probes;
    private readonly Readiness?[] readiness;
    private readonly TimeProvider clock;
    private readonly TimeSpan probeInterval;
    private readonly TimeSpan probeTimeout;
    private readonly string preferredBackendId;
    private int running;

    public LocalAdmissionIngress(IngressOptions options, IReadOnlyList<LocalAdmissionSource> sources,
        string preferredBackendId, TimeSpan probeInterval, TimeSpan probeTimeout, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(options.Backends);
        if (probeInterval <= TimeSpan.Zero || probeInterval > TimeSpan.FromMinutes(1) ||
            probeTimeout <= TimeSpan.Zero || probeTimeout > TimeSpan.FromSeconds(30) ||
            probeInterval >= options.ReadinessMaxAge || options.ReadinessMaxAge <= TimeSpan.FromSeconds(1))
            throw new ArgumentException("Invalid probe deadlines.");
        this.clock = clock ?? TimeProvider.System;
        this.probeInterval = probeInterval;
        this.probeTimeout = probeTimeout;
        this.preferredBackendId = preferredBackendId;
        ingress = new Ingress(options, ReadSnapshot, this.clock);

        if (sources.Count != options.Backends.Count ||
            sources.Any(s => s is null || string.IsNullOrWhiteSpace(s.BackendId)) ||
            sources.Select(s => s.BackendId).Distinct(StringComparer.Ordinal).Count() != sources.Count ||
            sources.Select(s => s.StatusPort).Distinct().Count() != sources.Count ||
            !sources.Any(s => s.BackendId == preferredBackendId))
            throw new ArgumentException("A distinct observation source is required for each backend.", nameof(sources));
        var byId = sources.ToDictionary(s => s.BackendId, StringComparer.Ordinal);
        probes = options.Backends.Select(backend =>
        {
            if (!byId.TryGetValue(backend.Id, out var source))
                throw new ArgumentException("Observation source does not match a backend.", nameof(sources));
            return new LocalAdmissionProbe(source, backend, this.clock, options.ReadinessMaxAge);
        }).ToArray();
        readiness = new Readiness?[probes.Length];
    }

    internal SelectionSnapshot ReadSnapshot()
    {
        var observations = new List<Readiness>(readiness.Length);
        for (var index = 0; index < readiness.Length; index++)
        {
            if (Volatile.Read(ref readiness[index]) is { } observation) observations.Add(observation);
        }
        return new SelectionSnapshot(preferredBackendId, observations);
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
            var tasks = new Task[probes.Length + 1];
            tasks[0] = relay;
            for (var index = 0; index < probes.Length; index++)
                tasks[index + 1] = PollAsync(index, stop.Token);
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
            Volatile.Write(ref running, 0);
        }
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
                try { result = await probes[index].ReadAsync(request.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (request.IsCancellationRequested) { }
                Volatile.Write(ref readiness[index], result);
                await Task.Delay(probeInterval, clock, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { Volatile.Write(ref readiness[index], null); }
    }
}
