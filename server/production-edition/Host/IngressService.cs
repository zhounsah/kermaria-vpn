using System.Security.Cryptography.X509Certificates;
using Kermaria.ServerProduction;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

internal sealed record IngressConfigurationPath(string Path, string? Sha256);
internal sealed record ObservationConfigurationPath(string Path, string? Sha256);

internal sealed class IngressService(IngressConfigurationPath path, IHostApplicationLifetime lifetime)
    : ObservationHostedService(lifetime, "Ingress")
{
    protected override async Task RunAsync(List<X509Certificate2> identities, Action onStarted, CancellationToken stop)
    {
        var configuration = IngressConfiguration.LoadProtected(path.Path, path.Sha256);
        Func<IngressPreferenceSelection?>? readPreferenceState = null;
        if (configuration.DynamicPreference)
        {
            if (path.Sha256 is not { } digest) throw new InvalidDataException("Dynamic preference requires a configuration digest.");
            var preferencePath = IngressPreferenceState.PathFor(path.Path, digest);
            var backendIds = configuration.Backends.Select(b => b.Id).ToArray();
            readPreferenceState = () =>
            {
                var state = IngressPreferenceState.Parse(
                    IngressConfiguration.ReadProtected(preferencePath, FileShare.Read | FileShare.Delete, IngressPreferenceState.MaxBytes),
                    digest, backendIds);
                return new IngressPreferenceSelection(state.PreferredBackendId, state.Revision);
            };
        }
        AdmissionIngress? active = null;
        using var pipeStop = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var pipe = path.Sha256 is { } sha256
            ? IngressRuntimePipe.RunAsync(sha256, configuration.Backends.Select(b => b.Id).ToArray(),
                () => Volatile.Read(ref active), pipeStop.Token)
            : Task.CompletedTask;
        try
        {
            if (configuration.VipScope() is not { } scope)
            {
                var relay = configuration.CreateWithPreferenceState(identities, null, readPreferenceState);
                Volatile.Write(ref active, relay);
                try { await relay.RunAsync(_ => onStarted(), stop); }
                finally { Interlocked.CompareExchange(ref active, null, relay); }
                return;
            }

            // Standby has no active relay and therefore no runtime observation.
            onStarted();
            Guid? ReadActivation() => IngressVipAdmission.ReadActivation(scope);
            await VipIngressSupervisor.RunAsync(ReadActivation, async (activation, lifetime) =>
            {
                var activeIdentities = new List<X509Certificate2>();
                AdmissionIngress? relay = null;
                try
                {
                    relay = configuration.CreateWithPreferenceState(activeIdentities, () => ReadActivation() == activation, readPreferenceState);
                    Volatile.Write(ref active, relay);
                    await relay.RunAsync(_ => Console.WriteLine("Ingress VIP listener bound"), lifetime);
                }
                finally
                {
                    if (relay is not null) Interlocked.CompareExchange(ref active, null, relay);
                    foreach (var identity in activeIdentities) identity.Dispose();
                }
            }, stop);
        }
        finally
        {
            Volatile.Write(ref active, null);
            pipeStop.Cancel();
            await pipe;
        }
    }
}

internal sealed class ObservationService(ObservationConfigurationPath path, IHostApplicationLifetime lifetime)
    : ObservationHostedService(lifetime, "Observation")
{
    protected override Task RunAsync(List<X509Certificate2> identities, Action onStarted, CancellationToken stop) =>
        ObservationConfiguration.LoadProtected(path.Path, path.Sha256).Create(identities).RunAsync(_ => onStarted(), stop);
}

internal abstract class ObservationHostedService(IHostApplicationLifetime lifetime, string service) : IHostedService
{
    private readonly CancellationTokenSource stop = new();
    private readonly List<X509Certificate2> identities = [];
    private Task? run;
    private int stopping;
    private int disposeScheduled;

    protected abstract Task RunAsync(List<X509Certificate2> identities, Action onStarted, CancellationToken stop);

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            run = RunAsync(identities, () => started.TrySetResult(), stop.Token);
            var completed = await Task.WhenAny(started.Task, run).WaitAsync(cancellationToken);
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
