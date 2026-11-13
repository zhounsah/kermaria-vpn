using Kermaria.Agent;

// Opt-in regression cases for delayed visibility and rollback of the owned IPv4 MTU.
internal static class MtuConvergenceTests
{
    internal static async Task RunAsync()
    {
        int actual = 65535, desired = 65535, reads = 0, lag = 0;
        var writes = new List<int>();
        Task<int> Read(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (++reads <= 2) return Task.FromResult(0);
            if (lag > 0) lag--;
            else actual = desired;
            return Task.FromResult(actual);
        }
        Task Write(int value, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            writes.Add(value); desired = value; lag = 2;
            return Task.CompletedTask;
        }
        var lease = await WintunMtuLease.AcquireAsync(Read, Write, CancellationToken.None);
        if (actual != 1500) throw new Exception("MTU cible non observé");
        await lease.RestoreAsync();
        if (actual != 65535 || !writes.SequenceEqual(new[] { 1500, 65535 })) throw new Exception("Restauration différée non observée");

        writes.Clear();
        Task<int> Stale(CancellationToken token) { token.ThrowIfCancellationRequested(); return Task.FromResult(65535); }
        Task NeverVisibleWrite(int value, CancellationToken token) { token.ThrowIfCancellationRequested(); writes.Add(value); return Task.CompletedTask; }
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(800));
        bool refused = false;
        try { _ = await WintunMtuLease.AcquireAsync(Stale, NeverVisibleWrite, deadline.Token); }
        catch (OperationCanceledException) { refused = true; }
        catch (InvalidDataException) { refused = true; }
        if (!refused || !writes.SequenceEqual(new[] { 1500, 65535 })) throw new Exception("Retour arrière non demandé après expiration de la convergence");
        Console.WriteLine("Convergence MTU différée : PASS (simulation)");
    }
}
