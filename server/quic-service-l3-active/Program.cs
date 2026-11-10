using System.Diagnostics;
using System.Security.Cryptography;
using System.Formats.Asn1;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Kermaria.QuicActive;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Win32.SafeHandles;

if (!OperatingSystem.IsWindows() || !WindowsServiceHelpers.IsWindowsService() || args.Length != 0)
    throw new InvalidOperationException("Entrée SCM ACTIVE uniquement, sans argument.");
using (var identity = WindowsIdentity.GetCurrent())
    if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new InvalidOperationException("LocalSystem requis.");
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "KermariaVpnQuicL3Active");
builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(45));
builder.Services.AddHostedService<RelayService>();
await builder.Build().RunAsync();

internal sealed class RelayService : IHostedService
{
    private static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "L3RelayActive");
    private readonly IHostApplicationLifetime lifetime;
    public RelayService(IHostApplicationLifetime lifetime) => this.lifetime = lifetime;
    private readonly CancellationTokenSource pipeStop = new();
    private Process? process;
    private SafeFileHandle? job;
    private FileStream? binaryLock, stdout, stderr;
    private Task? outPump, errPump, pipeTask, monitorTask;
    private readonly CancellationTokenSource monitorStop = new();
    private readonly SemaphoreSlim lifecycle = new(1, 1);
    private ProcessStartInfo? relayInfo;
    private string crlPath = P("client.crl");
    private Uri? crlHealthUri;
    private static readonly HttpClient CrlHttp = new(new HttpClientHandler {AllowAutoRedirect=false,UseProxy=false}) {Timeout=TimeSpan.FromSeconds(3)};
    private int stopping;
    private int shutdownSeconds;
    private static string P(string name) => Path.Combine(Root, name);

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            Protection.Directory(Root);
            foreach (var name in new[] { "service.json", "kvp-server-active.exe", "server.der", "server-key.der", "client-ca.der", "client.crl", "policy.json", "policy.sig", "policy-public.bin", "journal-key.bin", "policy-state", "stdout.log", "stderr.log", "admin-audit.jsonl" })
                Protection.File(P(name), name is "service.json" or "server-key.der" or "journal-key.bin" or "policy-state" or "stdout.log" or "stderr.log" or "admin-audit.jsonl");
            var config = ActiveConfig.Parse(System.IO.File.ReadAllBytes(P("service.json")));
            if (config.ListenerConfigFile is { } listenerConfigFile) {
                Protection.Directory(Path.GetDirectoryName(listenerConfigFile)!);
                Protection.File(listenerConfigFile, true);
            }
            crlPath = config.CrlPath ?? P("client.crl");
            crlHealthUri = config.CrlHealthUrl is null ? null : new Uri(config.CrlHealthUrl);
            Protection.Directory(Path.GetDirectoryName(crlPath)!);
            Protection.File(crlPath);
            shutdownSeconds = config.ShutdownSeconds;
            binaryLock = new FileStream(P("kvp-server-active.exe"), FileMode.Open, FileAccess.Read, FileShare.Read);
            config.VerifyBinary(binaryLock);
            stdout = new FileStream(P("stdout.log"), FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough | FileOptions.Asynchronous);
            stderr = new FileStream(P("stderr.log"), FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough | FileOptions.Asynchronous);
            var info = new ProcessStartInfo(P("kvp-server-active.exe")) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, WorkingDirectory = Root };
            foreach (var key in info.Environment.Keys.Where(k => k.StartsWith("KVPN_", StringComparison.OrdinalIgnoreCase)).ToArray()) info.Environment.Remove(key);
            info.Environment["KVPN_ACTIVE_REQUIRE_CLIENT_CRL"] = "ACTIVE";
            info.Environment["KVPN_ACTIVE_SHUTDOWN_STDIN"] = "ACTIVE";
            info.Environment["KVPN_ACTIVE_CLIENT_CRL"] = crlPath;
            info.Environment["KVPN_ACTIVE_POLICY_ORGANIZATION"] = config.Organization;
            info.Environment["KVPN_ACTIVE_POLICY_STATE"] = P("policy-state");
            info.Environment["KVPN_ACTIVE_POLICY_JOURNAL_KEY"] = P("journal-key.bin");
            info.Environment["KVPN_ACTIVE_ALLOWED_PEERS"] = string.Join(',', config.AllowedPeers);
            if (config.ListenerConfigFile is { } listenersFile) info.Environment["KVPN_ACTIVE_LISTENERS_FILE"] = listenersFile;
            if(config.AdministrationFile is not null)ActiveAdministration.Load(config.AdministrationFile).Apply(info);
            foreach (var arg in new[] { config.Listeners[0], P("server.der"), P("server-key.der"), P("client-ca.der"), P("policy.json"), P("policy.sig"), P("policy-public.bin") }) info.ArgumentList.Add(arg);
            if (config.ListenerConfigFile is null && config.Listeners.Length == 2) { info.ArgumentList.Add("--second-listen"); info.ArgumentList.Add(config.Listeners[1]); }
            relayInfo = info;
            byte[] crlHash = ReadCrl();
            await RequireCrlEndpointAsync(crlHash,cancellationToken);
            await StartChild(info, cancellationToken);
            pipeTask = AdminPipe.RunAsync(() => process is { HasExited: false }, () => lifetime.StopApplication(), P("admin-audit.jsonl"), pipeStop.Token);
            monitorTask = MonitorAsync(crlHash, monitorStop.Token);
        }
        catch { Cleanup(); throw; }
    }

    private async Task StartChild(ProcessStartInfo info, CancellationToken cancellationToken)
    {
        job = Job.Create();
        process = Process.Start(info) ?? throw new InvalidOperationException("Création du relais impossible.");
        try { Job.Assign(job, process); } catch { process.Kill(true); throw; }
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        outPump = Pump(process.StandardOutput.BaseStream, stdout!);
        errPump = PumpError(process.StandardError.BaseStream, stderr!, ready);
        var exit = process.WaitForExitAsync();
        var delay = Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
        var first = await Task.WhenAny(ready.Task, exit, outPump, errPump, delay);
        if (first != ready.Task || process.HasExited) throw new InvalidOperationException("Le relais n'a pas signalé son état prêt.");
        await ready.Task;
    }
    private static async Task PumpError(Stream input, Stream output, TaskCompletionSource ready)
    {
        byte[] buffer = new byte[4096];
        var line = new List<byte>(256);
        int count;
        while ((count = await input.ReadAsync(buffer)) != 0)
        {
            await output.WriteAsync(buffer.AsMemory(0, count)); await output.FlushAsync();
            for (int i = 0; i < count; i++)
            {
                byte c = buffer[i];
                if (c == 10)
                {
                    if (!ready.Task.IsCompleted)
                    {
                        try { using var doc = JsonDocument.Parse(line.ToArray()); var root = doc.RootElement;
                            if (root.TryGetProperty("event", out var ev) && ev.GetString() == "ready" && root.TryGetProperty("mode", out var mode) && mode.GetString() == "ACTIVE_CANDIDATE") ready.TrySetResult();
                        } catch (JsonException) { }
                    }
                    line.Clear();
                }
                else if (line.Count < 8192) line.Add(c);
                else if (!ready.Task.IsCompleted) throw new InvalidDataException("Ligne de démarrage trop longue.");
            }
        }
    }
    private static async Task Pump(Stream input, Stream output)
    {
        byte[] buffer = new byte[4096];
        int count;
        while ((count = await input.ReadAsync(buffer)) != 0) { await output.WriteAsync(buffer.AsMemory(0, count)); await output.FlushAsync(); }
    }
    // La signature et la chaîne de la CRL sont vérifiées par le relais Rust au démarrage.
    // Cette lecture contrôle aussi son échéance pendant toute la durée de la session.
    private byte[] ReadCrl()
    {
        Protection.Directory(Path.GetDirectoryName(crlPath)!);
        Protection.File(crlPath);
        byte[] bytes = System.IO.File.ReadAllBytes(crlPath);
        var outer = new AsnReader(bytes, AsnEncodingRules.DER).ReadSequence();
        var tbs = outer.ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) tbs.ReadInteger();
        tbs.ReadEncodedValue(); // signature algorithm
        tbs.ReadEncodedValue(); // issuer
        DateTimeOffset ReadTime() => tbs.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? tbs.ReadUtcTime() : tbs.ReadGeneralizedTime();
        var thisUpdate = ReadTime();
        var nextUpdate = ReadTime();
        if (thisUpdate > DateTimeOffset.UtcNow || nextUpdate <= DateTimeOffset.UtcNow) throw new InvalidDataException("CRL non valide dans le temps.");
        return SHA256.HashData(bytes);
    }
    private async Task RequireCrlEndpointAsync(byte[] expected,CancellationToken token)
    {
        if(crlHealthUri is null) return; // Legacy V2-12 configuration is unchanged.
        using var response=await CrlHttp.GetAsync(crlHealthUri,HttpCompletionOption.ResponseHeadersRead,token);
        if(response.StatusCode != System.Net.HttpStatusCode.OK || response.Content.Headers.ContentLength is > 1048576)
            throw new InvalidDataException("Publication HTTP CRL indisponible.");
        await using var input=await response.Content.ReadAsStreamAsync(token);
        using var buffer=new MemoryStream();byte[] chunk=new byte[8192];int count;
        while((count=await input.ReadAsync(chunk,token))!=0){if(buffer.Length+count>1048576)throw new InvalidDataException("CRL HTTP trop grande.");buffer.Write(chunk,0,count);}
        if(!CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(buffer.GetBuffer().AsSpan(0,(int)buffer.Length))))
            throw new InvalidDataException("Publication HTTP et CRL locale différentes.");
    }
    private async Task StopChild(CancellationToken token)
    {
        if (process is null || outPump is null || errPump is null) return;
        var child = process;
        async Task Exit() { await child.WaitForExitAsync(); if (!RelayExit.AcceptedDuringStop(child.ExitCode)) throw new InvalidOperationException("Arrêt du relais en erreur."); }
        await ShutdownProtocol.StopAsync(child.StandardInput.BaseStream, Exit(), Task.WhenAll(outPump, errPump),
            () => { job?.Dispose(); job = null; }, TimeSpan.FromSeconds(shutdownSeconds), token);
        job?.Dispose(); job = null; child.Dispose(); process = null;
    }
    private async Task MonitorAsync(byte[] hash, CancellationToken token)
    {
        byte[]? nextHash = null;
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), token);
                await lifecycle.WaitAsync(token);
                try
                {
                    if (process is null || pipeTask!.IsCompleted) throw new InvalidOperationException("Relais ou pipe arrêté.");
                    nextHash = null;
                    byte[] current = ReadCrl();
                    await RequireCrlEndpointAsync(current,token);
                    nextHash = current;
                    bool changed = !CryptographicOperations.FixedTimeEquals(hash, current);
                    if (process.HasExited || outPump!.IsCompleted || errPump!.IsCompleted)
                        throw new InvalidOperationException("Relais ou audit arrêté.");
                    if (changed)
                    {
                        await StopChild(token);
                        if (!CryptographicOperations.FixedTimeEquals(current, ReadCrl())) throw new InvalidDataException("CRL modifiée pendant le redémarrage.");
                        // Rust valide signature, fraîcheur et politique avant d'ouvrir son écoute.
                        await StartChild(relayInfo!, token);
                        if (!CryptographicOperations.FixedTimeEquals(current, ReadCrl())) throw new InvalidDataException("CRL modifiée après démarrage.");
                        AdminPipe.Audit(P("admin-audit.jsonl"), "SYSTEM", "crl_reload", Convert.ToHexString(hash), "success:" + Convert.ToHexString(current));
                        hash = current;
                    }
                }
                finally { lifecycle.Release(); }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            try { AdminPipe.Audit(P("admin-audit.jsonl"), "SYSTEM", "crl_supervision", Convert.ToHexString(hash), "failure:" + (nextHash is null ? "unavailable" : Convert.ToHexString(nextHash)) + ":" + ex.GetType().Name); }
            catch { /* Impossible d’écrire l’audit : arrêt immédiat. */ }
            Environment.Exit(1);
        }
    }
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        Interlocked.Exchange(ref stopping, 1);
        monitorStop.Cancel(); pipeStop.Cancel();
        try
        {
            if (monitorTask is not null) await monitorTask;
            if (pipeTask is not null) await pipeTask;
            await lifecycle.WaitAsync(cancellationToken);
            try { await StopChild(cancellationToken); } finally { lifecycle.Release(); }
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
