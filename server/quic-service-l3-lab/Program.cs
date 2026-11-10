using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Kermaria.QuicLab;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Win32.SafeHandles;

if (!OperatingSystem.IsWindows() || !WindowsServiceHelpers.IsWindowsService() || args.Length != 0)
    throw new InvalidOperationException("Entrée SCM LAB_ONLY uniquement, sans argument.");
using (var identity = WindowsIdentity.GetCurrent())
    if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem requis.");
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "KermariaVpnQuicL3Lab");
builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(45));
builder.Services.AddHostedService<RelayService>();
await builder.Build().RunAsync();

internal sealed class RelayService : IHostedService
{
    private static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "L3RelayLab");
    private Process? process;
    private SafeFileHandle? job;
    private FileStream? binaryLock, stdout, stderr;
    private Task? outPump, errPump;
    private int stopping;
    private int shutdownSeconds;
    private static string P(string name) => Path.Combine(Root, name);

    public Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            Protection.Directory(Root);
            foreach (var name in new[] { "service.json", "kvp-server-lab.exe", "server.der", "server-key.der", "client-ca.der", "client.crl", "policy.json", "policy.sig", "policy-public.bin", "journal-key.bin", "policy-state", "stdout.log", "stderr.log" })
                Protection.File(P(name), name is "service.json" or "server-key.der" or "journal-key.bin" or "policy-state" or "stdout.log" or "stderr.log");
            var config = RelayConfig.Parse(System.IO.File.ReadAllBytes(P("service.json")));
            if (config.ListenerConfigFile is { } listenerConfigFile) {
                Protection.Directory(Path.GetDirectoryName(listenerConfigFile)!);
                Protection.File(listenerConfigFile, true);
            }
            shutdownSeconds = config.ShutdownSeconds;
            binaryLock = new FileStream(P("kvp-server-lab.exe"), FileMode.Open, FileAccess.Read, FileShare.Read);
            config.VerifyBinary(binaryLock);
            stdout = new FileStream(P("stdout.log"), FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough | FileOptions.Asynchronous);
            stderr = new FileStream(P("stderr.log"), FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough | FileOptions.Asynchronous);
            var info = new ProcessStartInfo(P("kvp-server-lab.exe")) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, WorkingDirectory = Root };
            foreach (var key in info.Environment.Keys.Where(k => k.StartsWith("KVPN_", StringComparison.OrdinalIgnoreCase)).ToArray()) info.Environment.Remove(key);
            info.Environment["KVPN_LAB_REQUIRE_CLIENT_CRL"] = "LAB_ONLY";
            info.Environment["KVPN_LAB_SHUTDOWN_STDIN"] = "LAB_ONLY";
            info.Environment["KVPN_LAB_CLIENT_CRL"] = P("client.crl");
            info.Environment["KVPN_LAB_POLICY_ORGANIZATION"] = config.Organization;
            info.Environment["KVPN_LAB_POLICY_STATE"] = P("policy-state");
            info.Environment["KVPN_LAB_POLICY_JOURNAL_KEY"] = P("journal-key.bin");
            info.Environment["KVPN_LAB_ALLOWED_PEERS"] = string.Join(',', config.AllowedPeers);
            if (config.ListenerConfigFile is { } listenersFile) info.Environment["KVPN_LAB_LISTENERS_FILE"] = listenersFile;
            foreach (var arg in new[] { config.Listeners[0], P("server.der"), P("server-key.der"), P("client-ca.der"), P("policy.json"), P("policy.sig"), P("policy-public.bin") }) info.ArgumentList.Add(arg);
            if (config.ListenerConfigFile is null && config.Listeners.Length == 2) { info.ArgumentList.Add("--second-listen"); info.ArgumentList.Add(config.Listeners[1]); }
            job = Job.Create();
            process = Process.Start(info) ?? throw new InvalidOperationException("Création du relais impossible.");
            try { Job.Assign(job, process); } catch { process.Kill(true); throw; }
            outPump = Pump(process.StandardOutput.BaseStream, stdout);
            errPump = Pump(process.StandardError.BaseStream, stderr);
            _ = WatchAsync(process, outPump, errPump);
            return Task.CompletedTask;
        }
        catch { Cleanup(); throw; }
    }

    private static async Task Pump(Stream input, Stream output)
    {
        byte[] buffer = new byte[4096];
        int count;
        while ((count = await input.ReadAsync(buffer)) != 0) { await output.WriteAsync(buffer.AsMemory(0, count)); await output.FlushAsync(); }
    }
    private async Task WatchAsync(Process child, Task output, Task error)
    {
        var exited = child.WaitForExitAsync();
        await Task.WhenAny(exited, output, error);
        if (Volatile.Read(ref stopping) == 0) Environment.Exit(1); // Sortie enfant ou audit défaillant : fermeture du Job.
    }
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref stopping, 1);
        try
        {
            if (process is not null && outPump is not null && errPump is not null)
            {
                var child = process;
                async Task WaitForSuccessfulExit()
                {
                    await child.WaitForExitAsync();
                    if (child.ExitCode != 0) throw new InvalidOperationException("Le relais s'est arrêté en erreur.");
                }
                await ShutdownProtocol.StopAsync(child.StandardInput.BaseStream, WaitForSuccessfulExit(), Task.WhenAll(outPump, errPump),
                    () => { job?.Dispose(); job = null; }, TimeSpan.FromSeconds(shutdownSeconds), cancellationToken);
            }
        }
        finally { Cleanup(); }
    }
    private void Cleanup() { job?.Dispose(); process?.Dispose(); binaryLock?.Dispose(); stdout?.Dispose(); stderr?.Dispose(); }
}

internal static class Job
{
    [StructLayout(LayoutKind.Sequential)] private struct BasicLimits { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimits { public BasicLimits BasicLimitInformation; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string? name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref ExtendedLimits info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    internal static SafeFileHandle Create()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw new System.ComponentModel.Win32Exception();
        var limits = new ExtendedLimits { BasicLimitInformation = new BasicLimits { LimitFlags = 0x2000 } };
        if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>())) { job.Dispose(); throw new System.ComponentModel.Win32Exception(); }
        return job;
    }
    internal static void Assign(SafeFileHandle job, Process process) { if (!AssignProcessToJobObject(job, process.Handle)) throw new System.ComponentModel.Win32Exception(); }
}
