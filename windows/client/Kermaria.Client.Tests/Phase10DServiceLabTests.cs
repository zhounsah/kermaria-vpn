using System.IO;
using Kermaria.Agent;

// LAB_ONLY lifecycle tests. No native driver, TLS peer or Connected state.
internal static class Phase10DServiceLabTests
{
    internal static async Task RunAsync()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var presenceFailed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancellationObserved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var siblingExited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverLost = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int cancelled = 0;
        async Task BlockedTx(CancellationToken token)
        {
            using var registration = token.Register(() => {
                Interlocked.Exchange(ref cancelled, 1); cancellationObserved.TrySetResult();
            });
            entered.TrySetResult();
            // Model an uninterruptible data IOCTL. Only explicit release drains it.
            await release.Task;
        }
        async Task Rx(CancellationToken token)
        {
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { siblingExited.TrySetResult(); }
        }
        await using var pumps = new PreparedFramePumpsLab(BlockedTx,
            Rx, neverLost.Task, CancellationToken.None,
            presence: tx => {
                if (tx && entered.Task.IsCompleted)
                {
                    presenceFailed.TrySetResult();
                    throw new IOException("KPH1 refusé pendant TX bloqué");
                }
            });
        try
        {
            await pumps.Reserved.WaitAsync(TimeSpan.FromSeconds(3));
            pumps.ReleaseAfterAck();
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await presenceFailed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await pumps.Stopped.WaitAsync(TimeSpan.FromSeconds(1));
            await cancellationObserved.Task.WaitAsync(TimeSpan.FromSeconds(1));
            // The cancelled sibling exits while the initiating worker remains
            // blocked. Completion must preserve the KPH1 IOException.
            await siblingExited.Task.WaitAsync(TimeSpan.FromSeconds(1));
            if (Volatile.Read(ref cancelled) != 1 || pumps.DirectionsPresent || pumps.Completion.IsCompleted)
                throw new Exception("Échec KPH1 non signalé avant drainage de l'IOCTL bloqué");
        }
        finally { release.TrySetResult(); }
        try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); }
        catch (IOException)
        {
            Console.WriteLine("OK: perte KPH1 signalée et annulation avant drainage TX bloqué (doublures LAB_ONLY)");
            return;
        }
        throw new Exception("Perte KPH1 non propagée");
    }
}
