using System.Diagnostics;
using Kermaria.ServerTls;
using Kermaria.ServerProduction;
using Kermaria.ProductionMigration;
using Microsoft.Win32.SafeHandles;
internal sealed record HostConfigurationPath(string Path);
internal sealed class TlsEngineService(HostConfigurationPath path, IHostApplicationLifetime lifetime) : IHostedService
{
    private ProductionConfig? config;
    private Process? child;
    private SafeFileHandle? job;
    private FileStream? binary, guardBinary, package, configFile, stdout, stderr;
    private Task? outPump, errPump, monitor;
    private readonly CancellationTokenSource watchStop = new();
    private int stopping;

    public async Task StartAsync(CancellationToken stop)
    {
        try
        {
            config = ProductionConfig.LoadProtected(path.Path);
            using var endpointConfig=System.Text.Json.JsonDocument.Parse(File.ReadAllBytes(config.EngineConfig));
            ProductionGuard.VerifyEndpoint(config.ReceiptPath, config.ReceiptSha256, config.TargetMachine, "server", config.Version, config.PackageSha256,endpointConfig.RootElement.GetProperty("port").GetInt32());
            VerifiedBinary.VerifyManifest(config);
            VerifiedBinary.ProtectTree(Path.GetDirectoryName(config.GuardPath)!);
            binary = VerifiedBinary.Open(config.EnginePath, config.EngineSha256, config.SignerSha256);
            guardBinary = VerifiedBinary.Open(config.GuardPath, config.GuardSha256, config.SignerSha256);
            package = VerifiedBinary.OpenHash(config.PackagePath, config.PackageSha256);
            configFile = new FileStream(config.EngineConfig, FileMode.Open, FileAccess.Read, FileShare.Read);
            var trust = TrustWatch.FromEngineConfig(config.EngineConfig);
            trust.Check(DateTimeOffset.UtcNow);
            stdout = OpenLog("tls-engine.stdout.log"); stderr = OpenLog("tls-engine.stderr.log");
            job = Job.Create();
            child = Process.Start(VerifiedBinary.ProcessInfo(config)) ?? throw new IOException("Engine creation failed");
            try { Job.Assign(job, child); } catch { child.Kill(entireProcessTree: true); throw; }
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            outPump = child.StandardOutput.BaseStream.CopyToAsync(stdout);
            errPump = PumpError(child.StandardError.BaseStream, stderr, ready);
            var exit = child.WaitForExitAsync();
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(stop); startup.CancelAfter(TimeSpan.FromSeconds(config.StartSeconds));
            var first = await Task.WhenAny(ready.Task, exit, outPump, errPump).WaitAsync(startup.Token);
            if (first != ready.Task || child.HasExited) throw new IOException("No verified TLS engine readiness");
            await ready.Task;
            monitor = Monitor(exit, WatchTrust(trust, watchStop.Token));
        }
        catch
        {
            job?.Dispose();
            if (child is not null) { try { await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)); } catch { } }
            try { await Task.WhenAll(outPump ?? Task.CompletedTask, errPump ?? Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            Cleanup(); throw;
        }
    }
    private FileStream OpenLog(string name)
    {
        string file = Path.Combine(config!.LogDirectory, name);
        if (File.Exists(file)) Protection.File(file, true);
        var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough);
        try { Protection.File(file, true); return stream; } catch { stream.Dispose(); throw; }
    }
    private static async Task WatchTrust(TrustWatch trust, CancellationToken stop)
    {
        while (true) { await Task.Delay(TimeSpan.FromSeconds(1), stop); trust.Check(DateTimeOffset.UtcNow); }
    }
    private async Task Monitor(Task exit, Task trust)
    {
        try { await await Task.WhenAny(exit, outPump!, errPump!, trust); }
        catch { }
        if (Volatile.Read(ref stopping) == 0)
        {
            Environment.ExitCode = 1; job?.Dispose(); lifetime.StopApplication();
        }
    }
    private static async Task PumpError(Stream source, Stream log, TaskCompletionSource ready)
    {
        byte[] buffer = new byte[4096]; var line = new List<byte>(256);
        int count;
        while ((count = await source.ReadAsync(buffer)) != 0)
        {
            await log.WriteAsync(buffer.AsMemory(0, count)); await log.FlushAsync();
            for (int i = 0; i < count; i++)
            {
                if (buffer[i] == 10)
                {
                    if (!ready.Task.IsCompleted && ChildProtocol.Ready(line.ToArray())) ready.TrySetResult();
                    line.Clear();
                }
                else if (line.Count < 8192) line.Add(buffer[i]);
                else if (!ready.Task.IsCompleted) throw new InvalidDataException("Startup output exceeds bound");
            }
        }
    }
    public async Task StopAsync(CancellationToken stop)
    {
        Interlocked.Exchange(ref stopping, 1);
        watchStop.Cancel();
        try
        {
            if (child is not null && config is not null && outPump is not null && errPump is not null)
            {
                async Task<int> Exit() { await child.WaitForExitAsync(); return child.ExitCode; }
                await ChildProtocol.StopAsync(child.StandardInput.BaseStream, Exit(), Task.WhenAll(outPump, errPump),
                    () => job?.Dispose(), TimeSpan.FromSeconds(config.ShutdownSeconds), stop);
            }
        }
        finally
        {
            job?.Dispose();
            try { await Task.WhenAll(outPump ?? Task.CompletedTask, errPump ?? Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            Cleanup();
        }
    }
    private void Cleanup() { child?.Dispose(); binary?.Dispose(); guardBinary?.Dispose(); package?.Dispose(); configFile?.Dispose(); stdout?.Dispose(); stderr?.Dispose(); }
}
