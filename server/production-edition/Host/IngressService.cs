using System.Net;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ServerProduction;

internal sealed record IngressConfigurationPath(string Path, string? Sha256);
internal sealed record ObservationConfigurationPath(string Path, string? Sha256);

internal sealed class IngressService(IngressConfigurationPath path, IHostApplicationLifetime lifetime)
    : ObservationHostedService(lifetime, "Ingress")
{
    protected override Task RunAsync(List<X509Certificate2> identities, Action<IPEndPoint> onListening, CancellationToken stop) =>
        IngressConfiguration.LoadProtected(path.Path, path.Sha256).Create(identities).RunAsync(onListening, stop);
}

internal sealed class ObservationService(ObservationConfigurationPath path, IHostApplicationLifetime lifetime)
    : ObservationHostedService(lifetime, "Observation")
{
    protected override Task RunAsync(List<X509Certificate2> identities, Action<IPEndPoint> onListening, CancellationToken stop) =>
        ObservationConfiguration.LoadProtected(path.Path, path.Sha256).Create(identities).RunAsync(onListening, stop);
}

internal abstract class ObservationHostedService(IHostApplicationLifetime lifetime, string service) : IHostedService
{
    private readonly CancellationTokenSource stop = new();
    private readonly List<X509Certificate2> identities = [];
    private Task? run;
    private int stopping;
    private int disposeScheduled;

    protected abstract Task RunAsync(List<X509Certificate2> identities, Action<IPEndPoint> onListening, CancellationToken stop);

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            run = RunAsync(identities, _ => listening.TrySetResult(), stop.Token);
            var completed = await Task.WhenAny(listening.Task, run).WaitAsync(cancellationToken);
            if (completed == run)
            {
                await run;
                throw new InvalidOperationException();
            }
            _ = MonitorAsync(run);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            stop.Cancel();
            DisposeWhenStopped();
            throw;
        }
        catch
        {
            stop.Cancel();
            DisposeWhenStopped();
            throw new InvalidOperationException($"{service} startup failed");
        }
    }

    private async Task MonitorAsync(Task task)
    {
        try { await task; } catch { }
        if (Volatile.Read(ref stopping) == 0)
        {
            Console.Error.WriteLine($"{service} stopped unexpectedly");
            Environment.ExitCode = 1;
            lifetime.StopApplication();
        }
    }

    private void DisposeWhenStopped()
    {
        if (Interlocked.Exchange(ref disposeScheduled, 1) != 0) return;
        void DisposeIdentities()
        {
            foreach (var cert in identities) cert.Dispose();
            identities.Clear();
        }
        if (run is null || run.IsCompleted) DisposeIdentities();
        else _ = run.ContinueWith(_ => DisposeIdentities(), CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref stopping, 1);
        stop.Cancel();
        try { if (run is not null) await run.WaitAsync(cancellationToken); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            DisposeWhenStopped();
            stop.Dispose();
        }
    }
}
