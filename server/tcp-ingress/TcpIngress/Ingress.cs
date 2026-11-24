using System.Net;
using System.Net.Sockets;

namespace Kermaria.TcpIngress;

// Readiness is an application-level observation supplied by the caller, not a TCP probe.
public sealed record Backend(string Id, IPEndPoint Address);
public sealed record Readiness(string BackendId, bool Ready, DateTimeOffset ObservedAt);
public sealed record SelectionSnapshot(string PreferredBackendId, IReadOnlyList<Readiness> Readiness);

public sealed record IngressOptions(
    IPEndPoint ListenAddress, IReadOnlyList<Backend> Backends, int MaxConnections,
    TimeSpan ConnectTimeout, TimeSpan SessionTimeout, TimeSpan ReadinessMaxAge,
    int BufferSize = 16384, int Backlog = 128);

/// <summary>A passive byte relay. RunAsync is the only entry point that opens a listener.</summary>
public sealed class Ingress
{
    private const int MaxBackends = 32;
    private const long MaxRelayBufferBytes = 256L * 1024 * 1024;
    private readonly IngressOptions options;
    private readonly Func<SelectionSnapshot> snapshot;
    private readonly TimeProvider clock;
    private readonly Backend[] backends;

    public Ingress(IngressOptions options, Func<SelectionSnapshot> snapshot, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(options.ListenAddress);
        ArgumentNullException.ThrowIfNull(options.Backends);
        if (options.MaxConnections < 1 || options.MaxConnections > 10000 || options.Backlog < 1 || options.Backlog > 65535 ||
            options.BufferSize < 1024 || options.BufferSize > 1048576 ||
            2L * options.BufferSize * options.MaxConnections > MaxRelayBufferBytes ||
            options.ConnectTimeout <= TimeSpan.Zero || options.ConnectTimeout > TimeSpan.FromDays(1) ||
            options.ReadinessMaxAge <= TimeSpan.Zero ||
            (options.SessionTimeout != Timeout.InfiniteTimeSpan &&
                (options.SessionTimeout <= TimeSpan.Zero || options.SessionTimeout > TimeSpan.FromDays(1))))
            throw new ArgumentException("Invalid resource limits.", nameof(options));
        if (options.Backends.Count is < 2 or > MaxBackends)
            throw new ArgumentException("Between two and 32 distinct backends are required.", nameof(options));
        backends = options.Backends.Select(b => b is null || string.IsNullOrWhiteSpace(b.Id) || b.Address is null || b.Address.Port == 0 ||
                b.Address.Address.Equals(IPAddress.Any) || b.Address.Address.Equals(IPAddress.IPv6Any)
            ? throw new ArgumentException("Invalid backend.", nameof(options))
            : new Backend(b.Id, new IPEndPoint(b.Address.Address, b.Address.Port))).ToArray();
        if (backends.Select(b => b.Id).Distinct(StringComparer.Ordinal).Count() != backends.Length ||
            backends.Select(b => b.Address).Distinct().Count() != backends.Length)
            throw new ArgumentException("Backend IDs and endpoints must be distinct.", nameof(options));
        var listen = options.ListenAddress;
        if (backends.Any(b => b.Address.Port == listen.Port && listen.Port != 0 &&
            (listen.Address.Equals(IPAddress.Any) || listen.Address.Equals(IPAddress.IPv6Any) ||
             b.Address.Address.Equals(listen.Address) ||
             (IPAddress.IsLoopback(b.Address.Address) && IPAddress.IsLoopback(listen.Address)))))
            throw new ArgumentException("Backend may loop to listener.", nameof(options));
        this.options = options with { ListenAddress = new IPEndPoint(listen.Address, listen.Port), Backends = backends };
        this.snapshot = snapshot;
        this.clock = clock ?? TimeProvider.System;
    }

    // Called after binding, useful when the caller explicitly requests port 0. Exceptions stop the listener.
    public async Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onListening);
        using var listener = new Socket(options.ListenAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        if (listener.AddressFamily == AddressFamily.InterNetworkV6) listener.DualMode = false;
        listener.Bind(options.ListenAddress);
        var bound = (IPEndPoint)listener.LocalEndPoint!;
        if (backends.Any(b => b.Address.Port == bound.Port &&
            (bound.Address.Equals(IPAddress.Any) || bound.Address.Equals(IPAddress.IPv6Any) ||
             b.Address.Address.Equals(bound.Address) || (IPAddress.IsLoopback(b.Address.Address) && IPAddress.IsLoopback(bound.Address)))))
            throw new InvalidOperationException("Backend may loop to bound listener.");
        listener.Listen(options.Backlog);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var slots = new SemaphoreSlim(options.MaxConnections);
        var active = new HashSet<Task>();
        onListening(bound);
        try
        {
            while (true)
            {
                await slots.WaitAsync(stop.Token).ConfigureAwait(false);
                Socket client;
                try { client = await listener.AcceptAsync(stop.Token).ConfigureAwait(false); }
                catch { slots.Release(); throw; }
                active.RemoveWhere(t => t.IsCompleted);
                active.Add(HandleAsync(client, slots, stop.Token));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            stop.Cancel();
            await Task.WhenAll(active).ConfigureAwait(false);
        }
    }

    private async Task HandleAsync(Socket client, SemaphoreSlim slots, CancellationToken stop)
    {
        using (client)
        using (var session = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            if (options.SessionTimeout != Timeout.InfiniteTimeSpan)
                session.CancelAfter(options.SessionTimeout);
            try
            {
                // One immutable selection per session. A malformed or unavailable snapshot fails closed.
                var selection = snapshot();
                if (selection is null || selection.Readiness is null ||
                    selection.Readiness.Count > MaxBackends ||
                    !backends.Any(b => b.Id == selection.PreferredBackendId)) return;
                var observations = selection.Readiness.ToArray();
                if (observations.Any(r => r is null) || observations.GroupBy(r => r.BackendId, StringComparer.Ordinal).Any(g => g.Count() > 1)) return;
                var readinessByBackend = observations.ToDictionary(item => item.BackendId, StringComparer.Ordinal);
                var candidates = backends.OrderBy(b => b.Id == selection.PreferredBackendId ? 0 : 1);
                foreach (var backend in candidates)
                {
                    if (!readinessByBackend.TryGetValue(backend.Id, out var observation) || !IsReady(observation)) continue;
                    using var target = new Socket(backend.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                    using var connect = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
                    connect.CancelAfter(options.ConnectTimeout);
                    try { await target.ConnectAsync(backend.Address, connect.Token).ConfigureAwait(false); }
                    catch (SocketException error) when (error.SocketErrorCode is SocketError.ConnectionRefused or
                        SocketError.TimedOut or SocketError.NetworkUnreachable or SocketError.HostUnreachable) { continue; }
                    catch (OperationCanceledException) when (!session.IsCancellationRequested) { continue; }
                    // No fallback once a connection has been established or bytes may have moved.
                    if (!IsReady(observation)) return;
                    using var relayStop = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
                    var a = PumpAsync(client, target, relayStop);
                    var b = PumpAsync(target, client, relayStop);
                    await Task.WhenAll(a, b).ConfigureAwait(false);
                    return;
                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException) { }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (Exception) { /* Caller callback failures reject this session, not the listener. */ }
            finally { slots.Release(); }
        }
    }

    private bool IsReady(Readiness observation)
    {
        var now = clock.GetUtcNow();
        return observation.Ready && observation.ObservedAt <= now && now - observation.ObservedAt <= options.ReadinessMaxAge;
    }

    private async Task PumpAsync(Socket source, Socket destination, CancellationTokenSource stop)
    {
        try
        {
            var buffer = new byte[options.BufferSize];
            while (true)
            {
                var count = await source.ReceiveAsync(buffer, SocketFlags.None, stop.Token).ConfigureAwait(false);
                if (count == 0) { destination.Shutdown(SocketShutdown.Send); return; }
                var sent = 0;
                while (sent < count)
                {
                    var n = await destination.SendAsync(buffer.AsMemory(sent, count - sent), SocketFlags.None, stop.Token).ConfigureAwait(false);
                    if (n == 0) throw new IOException("Socket closed during send.");
                    sent += n;
                }
            }
        }
        catch { stop.Cancel(); throw; }
    }
}
