using System.Diagnostics;

using Kermaria.NativeGateway.Policy;
namespace Kermaria.NativeGateway.Host;

/// <summary>Durée monotone bornée et révocation côté serveur. La fermeture native de la session enlève les permis.</summary>
internal sealed class HostPolicyLease : IDisposable
{
    private readonly object gate = new();
    private readonly NativePeerBinding binding;
    private readonly IServerPeerAuthorization authorization;
    private readonly long started = Stopwatch.GetTimestamp();
    private readonly TimeSpan lifetime;
    private IDisposable? resource;
    private Timer? monitor;
    private CancellationTokenRegistration cancellation;
    private readonly TaskCompletionSource completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Task Completion => completion.Task;
    public Exception? Failure { get; private set; }
    private HostPolicyLease(NativePeerBinding binding, IServerPeerAuthorization authorization, TimeSpan lifetime, IDisposable resource)
    { this.binding = binding; this.authorization = authorization; this.lifetime = lifetime; this.resource = resource; }

    internal static HostPolicyLease Open(NativePeerBinding binding, IServerPeerAuthorization authorization, TimeSpan lifetime, Func<IDisposable> create, CancellationToken cancellationToken)
    {
        if (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(lifetime));
        cancellationToken.ThrowIfCancellationRequested(); binding.Check(authorization);
        var resource = create();
        var lease = new HostPolicyLease(binding, authorization, lifetime, resource);
        try
        {
            binding.Check(authorization); cancellationToken.ThrowIfCancellationRequested();
            lease.monitor = new Timer(_ => lease.Tick(), null, TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(100));
            lease.cancellation = cancellationToken.Register(lease.Dispose);
            return lease;
        }
        catch (Exception error) { lease.Dispose(); if (lease.Failure is not null) throw new AggregateException(error, lease.Failure); throw; }
    }
    private void Tick()
    {
        lock (gate)
        {
            if (resource is null) return;
            try
            {
                if (Stopwatch.GetElapsedTime(started) >= lifetime) { Close(); return; }
                binding.Check(authorization);
            }
            catch (Exception error) { Failure = error; Close(); }
        }
    }
    private void Close()
    {
        var current = resource; resource = null;
        monitor?.Dispose(); monitor = null;
        try { current?.Dispose(); completion.TrySetResult(); }
        catch (Exception error) { Failure = Failure is null ? error : new AggregateException(Failure, error); completion.TrySetException(Failure); }
    }
    public void Dispose()
    {
        lock (gate) Close();
        cancellation.Unregister();
    }
}


