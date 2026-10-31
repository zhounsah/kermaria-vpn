using Kermaria.Client;

internal static class ServiceShutdownTests
{
    internal static void Run()
    {
        using var stop = new CancellationTokenSource();
        var stuck = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var result = new ServiceLifecycle().Run(stuck.Task, stop.Cancel, stop.Token, TimeSpan.FromMilliseconds(100));
        if (result == 0 || clock.Elapsed > TimeSpan.FromSeconds(3))
            throw new Exception("Unresponsive service must fail within the shutdown deadline");

        using var cancellation = new CancellationTokenSource();
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        result = new ServiceLifecycle().Run(cancelled.Task, () => {
            cancellation.Cancel();
            cancelled.SetCanceled(cancellation.Token);
        }, cancellation.Token, TimeSpan.FromSeconds(1));
        if (result != 0) throw new Exception("Requested cancellation must be a clean stop");
        Console.WriteLine("OK: bounded shutdown and clean cancellation (without SCM)");
    }
}
