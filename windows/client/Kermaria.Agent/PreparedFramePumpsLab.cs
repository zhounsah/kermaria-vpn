using System.IO;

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
    internal Task Reserved { get; }
    internal Task Completion { get; }
    internal Task Stopped => stopped.Task;

    internal PreparedFramePumpsLab(Func<CancellationToken,Task> txPump, Func<CancellationToken,Task> rxPump,
        Task transportLoss, CancellationToken cancellationToken, Action<bool>? register = null, Action? cancel = null)
    {
        ArgumentNullException.ThrowIfNull(txPump); ArgumentNullException.ThrowIfNull(rxPump);
        loss = transportLoss ?? throw new ArgumentNullException(nameof(transportLoss));
        stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        this.register = register; this.cancel = cancel;
        tx = Worker(txPump, txPrepared, true); rx = Worker(rxPump, rxPrepared, false);
        Reserved = Task.WhenAll(txPrepared.Task, rxPrepared.Task);
        Completion = Monitor();
    }
    private async Task Worker(Func<CancellationToken,Task> pump, TaskCompletionSource ready, bool outgoing)
    {
        try
        {
            await Task.Yield();
            stop.Token.ThrowIfCancellationRequested();
            // The registration is executed by the task that owns this direction.
            // It is a revocable reservation, not permission to move frames.
            register?.Invoke(outgoing);
            stop.Token.ThrowIfCancellationRequested();
            ready.TrySetResult();
            await release.Task.WaitAsync(stop.Token).ConfigureAwait(false);
            await pump(stop.Token).ConfigureAwait(false);
            throw new IOException("Pompe LAB_ONLY arrêtée");
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        { ready.TrySetCanceled(stop.Token); throw; }
        catch (Exception error)
        { ready.TrySetException(error); throw; }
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
            await first.ConfigureAwait(false);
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
        if (!Reserved.IsCompletedSuccessfully || stop.IsCancellationRequested || loss.IsCompleted || Completion.IsCompleted)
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
