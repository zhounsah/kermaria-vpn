using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Agent;

internal static class LabServiceSessionTests
{
    private sealed class Resource : IDisposable
    {
        internal readonly TaskCompletionSource Disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Dispose() => Disposed.TrySetResult();
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static void Reject<T>(Action action) where T : Exception
    { try { action(); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static Dictionary<string, string> Valid() => new()
    {
        ["KVPN_LAB_SESSION_ENABLED"] = "LAB_ONLY",
        ["KVPN_LAB_SESSION_LOCAL_IP"] = "127.0.0.1", ["KVPN_LAB_SESSION_REMOTE_IP"] = "127.0.0.1",
        ["KVPN_LAB_SESSION_REMOTE_PORT"] = "4433", ["KVPN_LAB_SESSION_LUID"] = "42",
        ["KVPN_LAB_SESSION_INSTANCE_ID"] = "0102030405060708090A0B0C0D0E0F10",
        ["KVPN_LAB_SESSION_MAC"] = "020000000001", ["KVPN_LAB_SESSION_ORGANIZATION"] = "org-a",
        ["KVPN_LAB_SESSION_HUB"] = "hub-a", ["KVPN_LAB_SESSION_SERVER_NAME"] = "lab.invalid",
        ["KVPN_LAB_SESSION_PORT"] = "7", ["KVPN_LAB_SESSION_VLAN"] = "10",
        ["KVPN_LAB_SESSION_ROOT_SHA256"] = new string('A', 64), ["KVPN_LAB_SESSION_CLIENT_SHA256"] = new string('B', 64),
    };
    private static LabServiceSettings? Read(Dictionary<string, string> values) =>
        LabServiceSettings.Read(key => values.TryGetValue(key, out var value) ? value : null);

    internal static void CertificateIdentityTests()
    {
        using (var rootKey = RSA.Create(2048))
        using (var clientKey = RSA.Create(2048))
        {
            var rootRequest = new CertificateRequest("CN=LAB_ONLY root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var request = new CertificateRequest("CN=LAB_ONLY client", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            using var issued = request.Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), new byte[] { 1, 2, 3 });
            using var client = issued.CopyWithPrivateKey(clientKey);
            using var publicClient = X509CertificateLoader.LoadCertificate(client.RawData);
            LabServiceCertificates.ValidateIdentities(root, client, DateTime.UtcNow, X509RevocationMode.NoCheck);
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(root, publicClient, DateTime.UtcNow, X509RevocationMode.NoCheck));
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(root, client, DateTime.UtcNow.AddDays(2), X509RevocationMode.NoCheck));
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(client, client, DateTime.UtcNow, X509RevocationMode.NoCheck));
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(root, client, DateTime.UtcNow)); // no CRL: fail closed
            using var otherKey = RSA.Create(2048);
            var otherRequest = new CertificateRequest("CN=Other LAB_ONLY root", otherKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            otherRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var otherRoot = otherRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(otherRoot, client, DateTime.UtcNow, X509RevocationMode.NoCheck));
            var wrongRequest = new CertificateRequest("CN=LAB_ONLY server", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            wrongRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            using var wrong = wrongRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
            Reject<InvalidDataException>(() => LabServiceCertificates.ValidateIdentities(root, wrong, DateTime.UtcNow));
        }
    }

    internal static async Task RunAsync()
    {
        foreach (bool failDrain in new[] { false, true })
        {
            var resource = new Resource();
            var cleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? report = null;
            await Reject<ReadinessDrainPendingException>(LabServiceSession.WithRetainedResourceAsync(resource,
                () => Task.FromException(new ReadinessDrainPendingException(cleanup.Task)), value => report = value));
            Check(!resource.Disposed.Task.IsCompleted && report == "certificates_retained_until_session_cleanup", "resource released before cleanup");
            if (failDrain) cleanup.SetException(new IOException("cleanup failed")); else cleanup.SetResult();
            await resource.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }
        Check(Read([]) is null, "session enabled by default");
        var incompleteOptIn = Valid(); incompleteOptIn.Remove("KVPN_LAB_SESSION_ENABLED");
        Reject<InvalidDataException>(() => Read(incompleteOptIn));
        foreach (var field in Valid().Keys.Where(key => key != "KVPN_LAB_SESSION_ENABLED"))
            Reject<InvalidDataException>(() => Read(new() { [field] = "" }));
        var emptyOptIn = Valid(); emptyOptIn["KVPN_LAB_SESSION_ENABLED"] = "";
        Reject<InvalidDataException>(() => Read(emptyOptIn));
        var values = Valid(); var settings = Read(values)!;
        Check(settings.Profile.Luid == 42 && settings.Profile.Organization == "org-a" && settings.Remote.Port == 4433 &&
              settings.RootSha256.Length == 32 && settings.ClientSha256.Length == 32 &&
              settings.Profile.Port == 7 && settings.Profile.Vlan == 10 &&
              !settings.PresenceProbeEnabled && !settings.ActiveTrialEnabled,
              "valid LAB_ONLY configuration");
        var probeOnly = Valid(); probeOnly["KVPN_LAB_SESSION_PRESENCE_PROBE"] = "LAB_ONLY";
        Check(Read(probeOnly)!.PresenceProbeEnabled, "sonde de présence non activée explicitement");
        probeOnly["KVPN_LAB_SESSION_PRESENCE_PROBE"] = "true";
        Reject<InvalidDataException>(() => Read(probeOnly));
        Reject<InvalidDataException>(() => Read(new() { ["KVPN_LAB_SESSION_PRESENCE_PROBE"] = "LAB_ONLY" }));
        var activeOnly = Valid(); activeOnly["KVPN_LAB_SESSION_ACTIVE_TRIAL"] = "LAB_ONLY";
        Check(Read(activeOnly)!.ActiveTrialEnabled, "admission LAB_ONLY non activée explicitement");
        activeOnly["KVPN_LAB_SESSION_PRESENCE_PROBE"] = "LAB_ONLY";
        Reject<InvalidDataException>(() => Read(activeOnly));
        activeOnly.Remove("KVPN_LAB_SESSION_PRESENCE_PROBE");
        activeOnly["KVPN_LAB_SESSION_ACTIVE_TRIAL"] = "true";
        Reject<InvalidDataException>(() => Read(activeOnly));
        Reject<InvalidDataException>(() => Read(new() { ["KVPN_LAB_SESSION_ACTIVE_TRIAL"] = "LAB_ONLY" }));
        foreach (var (local, remote) in new[] { ("198.18.10.2", "198.18.10.1"), ("198.18.20.2", "198.18.20.1") })
        {
            var isolated = Valid(); isolated["KVPN_LAB_SESSION_LOCAL_IP"] = local; isolated["KVPN_LAB_SESSION_REMOTE_IP"] = remote;
            Check(Read(isolated) is not null, "configuration d'adresse de recette refusée");
        }
        foreach (var (field, bad) in new[] {
            ("ENABLED", "yes"), ("REMOTE_IP", "10.0.0.1"), ("LOCAL_IP", "0.0.0.0"),
            ("REMOTE_PORT", "0"), ("LUID", "0"), ("INSTANCE_ID", new string('0', 32)),
            ("PORT", "0"), ("PORT", "-1"), ("PORT", "4294967296"),
            ("VLAN", "0"), ("VLAN", "4095"), ("VLAN", "65536"),
            ("MAC", "010000000001"), ("ORGANIZATION", "org/a"), ("ROOT_SHA256", "short") })
        {
            var invalid = Valid(); invalid["KVPN_LAB_SESSION_" + field] = bad;
            Reject<Exception>(() => Read(invalid));
        }
        var missing = Valid(); missing.Remove("KVPN_LAB_SESSION_CLIENT_SHA256");
        Reject<InvalidDataException>(() => Read(missing));
        foreach (var field in new[] { "PORT", "VLAN" })
        {
            var noBinding = Valid(); noBinding.Remove("KVPN_LAB_SESSION_" + field);
            Reject<InvalidDataException>(() => Read(noBinding));
        }

        using (var stop = new CancellationTokenSource())
        {
            var jobCalled = false;
            var host = LabServiceSupervisor.RunAsync(null, t => Task.Delay(Timeout.Infinite, t),
                (_, _) => { jobCalled = true; return Task.CompletedTask; }, stop.Token);
            Check(!host.IsCompleted && !jobCalled, "disabled session ran");
            stop.Cancel(); await Reject<OperationCanceledException>(host);
        }
        using (var stop = new CancellationTokenSource())
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? report = null;
            var host = LabServiceSupervisor.RunAsync(null, _ => release.Task,
                (_, _) => throw new Exception("session unexpectedly started"), stop.Token,
                failureDrainTimeout: TimeSpan.FromMilliseconds(100), report: value => report = value);
            try
            {
                stop.Cancel(); await Reject<IOException>(host.WaitAsync(TimeSpan.FromSeconds(3)));
                Check(!release.Task.IsCompleted && report == "supervisor_drain_unconfirmed pending=inventory", "blocked inventory not reported");
            }
            finally { release.TrySetResult(); }
        }
        using (var stop = new CancellationTokenSource())
        {
            var ran = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var host = LabServiceSupervisor.RunAsync(settings, t => Task.Delay(Timeout.Infinite, t),
                (_, _) => { ran.TrySetResult(); return Task.CompletedTask; }, stop.Token);
            await ran.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await Reject<InvalidOperationException>(host);
        }
        using (var stop = new CancellationTokenSource())
        {
            var failed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task Inventory(CancellationToken t)
            { try { await Task.Delay(Timeout.Infinite, t); } finally { stopped.TrySetResult(); } }
            var host = LabServiceSupervisor.RunAsync(settings, Inventory, async (_, _) => await failed.Task, stop.Token);
            Check(!host.IsCompleted, "session should initially be running");
            failed.SetException(new IOException("late transport failure"));
            await Reject<IOException>(host.WaitAsync(TimeSpan.FromSeconds(3)));
            Check(stopped.Task.IsCompleted, "late session failure did not stop inventory");
        }
        using (var stop = new CancellationTokenSource())
        {
            var inventoryStopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task Inventory(CancellationToken t)
            { try { await Task.Delay(Timeout.Infinite, t); } finally { inventoryStopped.TrySetResult(); } }
            var host = LabServiceSupervisor.RunAsync(settings, Inventory,
                (_, _) => Task.FromException(new IOException("injected")), stop.Token);
            await Reject<IOException>(host);
            Check(inventoryStopped.Task.IsCompleted, "session error did not cancel inventory");
        }
        using (var stop = new CancellationTokenSource())
        using (var unblocked = new ManualResetEventSlim())
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var host = LabServiceSupervisor.RunAsync(settings, t => Task.Delay(Timeout.Infinite, t), (_, _) => {
                entered.TrySetResult(); unblocked.Wait(); return Task.CompletedTask;
            }, stop.Token);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Check(!host.IsCompleted, "synchronous session blocked startup or completed early");
            stop.Cancel(); unblocked.Set(); await Reject<OperationCanceledException>(host);
        }
        using (var stop = new CancellationTokenSource())
        using (var unblocked = new ManualResetEventSlim())
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? report = null;
            var host = LabServiceSupervisor.RunAsync(settings, t => Task.Delay(Timeout.Infinite, t), (_, _) => {
                entered.TrySetResult(); unblocked.Wait(); finished.TrySetResult(); return Task.CompletedTask;
            }, stop.Token, failureDrainTimeout: TimeSpan.FromMilliseconds(100), report: value => report = value);
            try
            {
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(3)); stop.Cancel();
                await Reject<IOException>(host.WaitAsync(TimeSpan.FromSeconds(3)));
                Check(!finished.Task.IsCompleted && report is not null && report.Contains("session"), "stop did not report retained session");
            }
            finally { unblocked.Set(); }
            await finished.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }
        using (var stop = new CancellationTokenSource())
        {
            var timeout = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var released = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task Session(LabServiceSettings _, CancellationToken t)
            {
                try { entered.TrySetResult(); await release.Task; }
                finally { released.TrySetResult(); }
            }
            var host = LabServiceSupervisor.RunAsync(settings, t => Task.Delay(Timeout.Infinite, t),
                Session, stop.Token, timeout.Task, TimeSpan.FromMilliseconds(100));
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            timeout.TrySetResult();
            try
            {
                await Reject<IOException>(host.WaitAsync(TimeSpan.FromSeconds(3)));
                Check(!released.Task.IsCompleted, "supervisor disposed an in-flight session");
            }
            finally { release.TrySetResult(); }
            await released.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }
        Console.WriteLine("OK: LAB_ONLY service opt-in, configuration validation and supervisor lifecycle (no SCM or driver)");
    }
}
