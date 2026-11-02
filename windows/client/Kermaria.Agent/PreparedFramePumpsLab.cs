using System.IO;

namespace Kermaria.Agent;

// The caller supplies the actual endpoint workers and a transport-loss observation.
// Preparation does not imply kernel readiness and never opens the data path itself.
internal sealed class PreparedFramePumpsLab : IAsyncDisposable
{
    private readonly CancellationTokenSource stop;
    private readonly TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource txPrepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource rxPrepared = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task tx, rx, loss;
    internal Task Prepared { get; }
    internal Task Completion { get; }
    internal Task Stopped => stopped.Task;

    internal PreparedFramePumpsLab(Func<CancellationToken,Task> txPump, Func<CancellationToken,Task> rxPump,
        Task transportLoss, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(txPump); ArgumentNullException.ThrowIfNull(rxPump);
        loss = transportLoss ?? throw new ArgumentNullException(nameof(transportLoss));
        stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        tx = Worker(txPump, txPrepared); rx = Worker(rxPump, rxPrepared);
        Prepared = Task.WhenAll(txPrepared.Task, rxPrepared.Task);
        Completion = Monitor();
    }
    private async Task Worker(Func<CancellationToken,Task> pump, TaskCompletionSource ready)
    {
        await Task.Yield();
        stop.Token.ThrowIfCancellationRequested();
        ready.TrySetResult();
        await release.Task.WaitAsync(stop.Token).ConfigureAwait(false);
        await pump(stop.Token).ConfigureAwait(false);
        throw new IOException("Pompe LAB_ONLY arrêtée");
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
            // Unblock preparation waiters even if cancellation preceded startup.
            txPrepared.TrySetCanceled(stop.Token); rxPrepared.TrySetCanceled(stop.Token);
            try { await Task.WhenAll(tx, rx).ConfigureAwait(false); } catch { }
        }
    }
    internal void ReleaseAfterAck()
    {
        if (!Prepared.IsCompletedSuccessfully || stop.IsCancellationRequested || loss.IsCompleted || Completion.IsCompleted)
            throw new InvalidOperationException("Préparation ou transport indisponible");
        if (!release.TrySetResult()) throw new InvalidOperationException("Pompes déjà libérées");
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await Completion.ConfigureAwait(false); } catch { }
        stop.Dispose();
    }
}
