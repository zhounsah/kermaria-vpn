using Kermaria.ServerProduction;

internal sealed record IngressConfigurationPath(string Path);

internal sealed class IngressService(IngressConfigurationPath path, IHostApplicationLifetime lifetime) : IHostedService
{
    private readonly CancellationTokenSource stop = new();
    private Task? run;
    private int stopping;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            var ingress = IngressConfiguration.LoadProtected(path.Path).Create();
            var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            run = ingress.RunAsync(_ => listening.TrySetResult(), stop.Token);
            var completed = await Task.WhenAny(listening.Task, run).WaitAsync(cancellationToken);
            if (completed == run) { await run; throw new InvalidOperationException(); }
            _ = MonitorAsync(run);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { stop.Cancel(); throw; }
        catch { stop.Cancel(); throw new InvalidOperationException("Ingress startup failed"); }
    }

    private async Task MonitorAsync(Task task)
    {
        try { await task; } catch { }
        if (Volatile.Read(ref stopping) == 0)
        {
            Console.Error.WriteLine("Ingress stopped unexpectedly");
            Environment.ExitCode = 1;
            lifetime.StopApplication();
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref stopping, 1);
        stop.Cancel();
        if (run is not null) { try { await run.WaitAsync(cancellationToken); } catch (OperationCanceledException) when (stop.IsCancellationRequested) { } }
        stop.Dispose();
    }
}
