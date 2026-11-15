using System.Diagnostics;
using System.Security.Principal;
using Kermaria.ServerTls;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Win32.SafeHandles;

try
{
    if (args.Length != 3 || args[1] != "--config" || args[0] is not ("--service" or "--check-host-config"))
        throw new InvalidOperationException("Usage: --service|--check-host-config --config ABSOLUTE_PATH");
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
    if (args[0] == "--check-host-config")
    {
        _ = HostConfig.LoadProtected(args[2]);
        Console.WriteLine("Protected host configuration checked; no child, key, policy or port opened.");
        return;
    }
    using (var identity = WindowsIdentity.GetCurrent())
        if (!WindowsServiceHelpers.IsWindowsService() || identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new InvalidOperationException("SCM LocalSystem entry required");
    var configuration = args[2];
    var builder = Host.CreateApplicationBuilder([]);
    builder.Services.AddWindowsService(options => options.ServiceName = HostConfig.ServiceName);
    builder.Services.Configure<HostOptions>(options => options.ShutdownTimeout = TimeSpan.FromSeconds(25));
    builder.Services.AddSingleton(new HostConfigurationPath(configuration));
    builder.Services.AddHostedService<TlsEngineService>();
    await builder.Build().RunAsync();
}
catch (Exception error)
{
    Console.Error.WriteLine("TLS host refused: " + error.GetType().Name);
    Environment.ExitCode = 1;
}

internal sealed record HostConfigurationPath(string Path);
internal sealed class TlsEngineService(HostConfigurationPath path, IHostApplicationLifetime lifetime) : IHostedService
{
    private HostConfig? config;
    private Process? child;
    private SafeFileHandle? job;
    private FileStream? binary, stdout, stderr;
    private Task? outPump, errPump, monitor;
    private readonly CancellationTokenSource watchStop = new();
    private int stopping;

    public async Task StartAsync(CancellationToken stop)
    {
        try
        {
            config = HostConfig.LoadProtected(path.Path);
            binary = config.LockAndVerifyBinary();
            var trust = TrustWatch.FromEngineConfig(config.EngineConfig);
            trust.Check(DateTimeOffset.UtcNow);
            stdout = OpenLog("tls-engine.stdout.log"); stderr = OpenLog("tls-engine.stderr.log");
            job = Job.Create();
            child = Process.Start(config.ProcessInfo()) ?? throw new IOException("Engine creation failed");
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
    private void Cleanup() { child?.Dispose(); binary?.Dispose(); stdout?.Dispose(); stderr?.Dispose(); }
}
