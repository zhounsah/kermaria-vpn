using Kermaria.Agent;

internal static class MtuStartupTests
{
    internal static async Task RunAsync()
    {
        int writes = 0;
        Task Write(int value, CancellationToken stop) { writes++; return Task.CompletedTask; }
        async Task<int> Unavailable(CancellationToken stop) { await Task.Delay(Timeout.InfiniteTimeSpan, stop); return 0; }
        bool timeout = false;
        try { _ = await WintunMtuLease.AcquireAsync(Unavailable, Write, CancellationToken.None); }
        catch (TimeoutException error) { timeout = ActiveConnectionPolicy.Retryable(error); }
        if (!timeout || writes != 0) throw new Exception("Un délai avant lecture initiale ne doit ni modifier le MTU ni bloquer sa reprise.");
        using var stopping = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        bool cancelled = false;
        try { _ = await WintunMtuLease.AcquireAsync(Unavailable, Write, stopping.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        if (!cancelled || writes != 0) throw new Exception("L’arrêt du service doit rester une annulation sans mutation.");
        bool invalid = false;
        try { _ = await WintunMtuLease.AcquireAsync(_ => Task.FromResult(12), Write, CancellationToken.None); }
        catch (InvalidDataException error) { invalid = !ActiveConnectionPolicy.Retryable(error); }
        if (!invalid || writes != 0) throw new Exception("Une valeur MTU invalide doit rester refusée.");
        Console.WriteLine("PASS : lecture MTU initiale lente, absence de mutation, reprise autorisée, arrêt et valeur invalide distincts (doubles).");
    }
}
