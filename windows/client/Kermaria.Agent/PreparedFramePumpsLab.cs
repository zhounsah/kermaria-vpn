using System.IO;
using System.Runtime.ExceptionServices;

namespace Kermaria.Agent;

// The caller supplies the actual endpoint workers and a transport-loss observation.
// Reservation does not imply kernel availability and never opens the data path itself.
internal sealed class PreparedFramePumpsLab : IAsyncDisposable
{
    private readonly CancellationTokenSource stop;
    private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource txPrepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource rxPrepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task tx, rx, loss;
    private readonly Action<bool>? register;
    private readonly Action? cancel;
    private readonly Action<bool>? presence;
    private Exception? failure;
    internal Task Reserved { get; }
    internal Task Completion { get; }
    internal Task Stopped => stopped.Task;
    internal Exception? Failure => Volatile.Read(ref failure);
    // This is a service-side liveness observation at an instant. It cannot
    // replace a kernel-owned presence contract or an authenticated QUIC ACK.
    internal bool DirectionsPresent => Reserved.IsCompletedSuccessfully &&
        !tx.IsCompleted && !rx.IsCompleted && !loss.IsCompleted &&
        !stop.IsCancellationRequested && !stopped.Task.IsCompleted;

    internal PreparedFramePumpsLab(Func<CancellationToken,Task> txPump, Func<CancellationToken,Task> rxPump,
        Task transportLoss, CancellationToken cancellationToken, Action<bool>? register = null, Action? cancel = null,
        Action<bool>? presence = null)
    {
        ArgumentNullException.ThrowIfNull(txPump); ArgumentNullException.ThrowIfNull(rxPump);
        loss = transportLoss ?? throw new ArgumentNullException(nameof(transportLoss));
        stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        this.register = register; this.cancel = cancel; this.presence = presence;
        tx = Worker(txPump, txPrepared, true); rx = Worker(rxPump, rxPrepared, false);
        Reserved = Task.WhenAll(txPrepared.Task, rxPrepared.Task);
        Completion = Monitor();
    }
    private async Task Worker(Func<CancellationToken,Task> pump, TaskCompletionSource ready, bool outgoing)
    {
        Task? running = null;
        try
        {
            await Task.Yield();
            stop.Token.ThrowIfCancellationRequested();
            // The registration is executed by the task that owns this direction.
            // It is a revocable reservation, not permission to move frames.
            register?.Invoke(outgoing);
            stop.Token.ThrowIfCancellationRequested();
            presence?.Invoke(outgoing); // first live sample precedes Reserved
            ready.TrySetResult();
            if (presence is null)
            {
                await release.Task.WaitAsync(stop.Token).ConfigureAwait(false);
                await pump(stop.Token).ConfigureAwait(false);
                throw new IOException("Pompe LAB_ONLY arrêtée");
            }
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested();
                if (running is null && release.Task.IsCompleted)
                    running = Task.Run(() => pump(stop.Token), CancellationToken.None);
                if (running?.IsCompleted == true)
                {
                    await running.ConfigureAwait(false);
                    throw new IOException("Pompe LAB_ONLY arrêtée");
                }
                var tick = Task.Delay(TimeSpan.FromMilliseconds(100), stop.Token);
                await Task.WhenAny(running ?? release.Task, tick).ConfigureAwait(false);
                stop.Token.ThrowIfCancellationRequested();
                if (running?.IsCompleted == true) continue;
                presence(outgoing);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        { ready.TrySetCanceled(stop.Token); throw; }
        catch (Exception error)
        {
            Interlocked.CompareExchange(ref failure, error, null);
            ready.TrySetException(error); throw;
        }
        finally
        {
            // A presence failure must reach the session owner before waiting
            // for an uninterruptible data IOCTL. The owner can then issue KVX1
            // while this task continues retaining the endpoint and buffers.
            stopped.TrySetResult();
            stop.Cancel();
            if (running is not null) { try { await running.ConfigureAwait(false); } catch { } }
        }
    }
    private async Task Monitor()
    {
        try
        {
            var first = await Task.WhenAny(tx, rx, loss).ConfigureAwait(false);
            if (first == loss)
            {
                await loss.ConfigureAwait(false);
                throw new IOException("Transport LAB_ONLY perdu");
            }
            try { await first.ConfigureAwait(false); }
            catch
            {
                // The failed worker cancels its sibling before draining. That
                // sibling can finish first; preserve the initiating failure.
                if (Failure is { } error) ExceptionDispatchInfo.Capture(error).Throw();
                throw;
            }
        }
        finally
        {
            stopped.TrySetResult(); // signal before waiting for potentially blocked IOCTLs
            stop.Cancel();
            // Cancellation can block in a synchronous IOCTL. Keep its task in
            // the rundown, but let the owner revoke the lease in parallel.
            Task? cancellation = cancel is null ? null : Task.Run(cancel);
            // Unblock preparation waiters even if cancellation preceded startup.
            txPrepared.TrySetCanceled(stop.Token); rxPrepared.TrySetCanceled(stop.Token);
            try { await Task.WhenAll(tx, rx).ConfigureAwait(false); } catch { }
            if (cancellation is not null) await cancellation.ConfigureAwait(false);
        }
    }
    internal void ReleaseAfterAck()
    {
        if (!DirectionsPresent || Completion.IsCompleted)
            throw new InvalidOperationException("Réservation ou transport indisponible");
        if (!release.TrySetResult()) throw new InvalidOperationException("Pompes déjà libérées");
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await Completion.ConfigureAwait(false); } catch { }
        stop.Dispose();
    }
}
