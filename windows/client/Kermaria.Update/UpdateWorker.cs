using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Update;

// Service-independent worker. It reports only what this process has observed.
public static class UpdateWorker
{
    public static async Task RunAsync(string directory, Action<string> report, CancellationToken stop)
        => await RunAsync(directory, report, stop, false);
    public static async Task RunAsync(string directory, Action<string> report, CancellationToken stop, bool active)
    {
        var profile = active ? UpdateProductProfile.Active : UpdateProductProfile.Lab;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var config = UpdateServiceConfiguration.Load(directory);
                var pipeline = PipelineConfiguration.Load(directory, profile.Mode);
                var renewal = UpdateRenewal.Load(directory, config, pipeline.Organization, active ? "PREPRODUCTION_CANDIDATE" : "LAB_ONLY");
                using var metadataKey = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
                using var packageKey = UpdateServiceConfiguration.ImportKey(config.PackagePublicKey);
                using var catalogKey = UpdateServiceConfiguration.ImportKey(pipeline.CatalogPublicKey);
                using var certificate = OpenCertificate(config.ClientCertificateSha256);
                var origin = new Uri(config.Origin);
                var binding = ReplayJournal.Binding(config.ClientId, origin, metadataKey.ExportSubjectPublicKeyInfo());
                using var journal = new ReplayJournal(directory, binding);
                // Existing provisioned clients have no inventory journal. Their order pipeline remains usable.
                using var inventory = File.Exists(Path.Combine(directory, "machine-inventory.v1.json"))
                    ? new MachineInventoryReporter(directory,
                        MachineInventoryReporter.Binding(config.ClientId, origin, config.ClientCertificateSha256),
                        ProtectedDirectory.Check, ProtectedDirectory.CheckFile)
                    : null;
                using var coordinator = new UpdateCoordinator(UpdateTransport.Create(certificate, directory, config), journal, directory, config.ClientId,
                    origin, new Uri(config.Endpoint), metadataKey, packageKey, ProtectedDirectory.Check, ProtectedDirectory.CheckFile,
                    (path, file) => Authenticode.Verify(path, file, config.CodeSignerCertificateSha256));
                coordinator.RequireCatalog(pipeline, catalogKey);
                string staging = Path.Combine(directory, "ApplyLab");
                var handedOff = await RunAutomaticAsync(
                    () => UpdateHandoff.Pending(staging),
                    async token =>
                    {
                        ValidateClientCertificate(certificate);
                        if (ExpiredPrelaunchRecovery.TryQuarantine(staging, journal.Read(), config, metadataKey, packageKey, profile)) return "expired_order_quarantined";
                        if (HandoffRecovery.TryStart(staging, journal.Read(), config, metadataKey, packageKey, profile)) return "recovery_handoff_started";
                        using var resultHttp = UpdateTransport.Create(certificate, directory, config);
                        return await UpdateResults.ReportAsync(directory, journal.Read(), config.ClientId, origin, metadataKey, resultHttp, token, profile);
                    },
                    async token => { ValidateClientCertificate(certificate); return await coordinator.PollAsync(token); },
                    prepared => UpdateHandoff.Start(prepared, staging, pipeline.ManagedMaintenance, profile, journal.Read()), TimeSpan.FromSeconds(config.PollIntervalSeconds), report, Task.Delay, stop,
                    () => {
                        if (active) {
                            ValidateClientCertificate(certificate);
                            using var recoveryHttp = UpdateTransport.Create(certificate, directory, config);
                            string? recovered = ExpiredPrelaunchRecovery.ReportQuarantinedFailure(staging,journal.Read(),config,metadataKey,packageKey,profile,recoveryHttp,stop);
                            if (recovered is not null) report(recovered);
                        }
                        else { LabMaintenance.RequireStoppedForMaintenance(pipeline.ManagedMaintenance); LabMaintenance.RequireDisconnectedMiniport(); }
                    },
                    inventory is null ? null : async token => {
                        ValidateClientCertificate(certificate);
                        using var inventoryHttp = UpdateTransport.Create(certificate, directory, config);
                        return await inventory.ReportAsync(inventoryHttp, origin, WindowsInstallerInventory.Installed(profile), token);
                    }, renewal is null ? null : async token => {
                        ValidateClientCertificate(certificate);
                        using var renewalHttp = UpdateTransport.Create(certificate, directory, config);
                        await renewal.EnsureAsync(renewalHttp, DateTimeOffset.UtcNow, token);
                    });
                if (handedOff) return; // ServiceMain reports Stopped; helper waits for it before opening journal.
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
                System.Text.Json.JsonException or CryptographicException or ArgumentException or System.Security.SecurityException)
            {
                report("configuration_or_identity_unavailable");
                try { await Task.Delay(TimeSpan.FromSeconds(60), stop); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            }
        }
    }

    internal static async Task<bool> RunAutomaticAsync<T>(Func<bool> pending, Func<CancellationToken, Task<string>> reconcile,
        Func<CancellationToken, Task<T>> poll, Action<T> handoff, TimeSpan interval, Action<string> report,
        Func<TimeSpan, CancellationToken, Task> delay, CancellationToken stop, Action? beforePoll = null,
        Func<CancellationToken, Task<string>>? inventory = null, Func<CancellationToken, Task>? renew = null) where T : IDisposable
    {
        var nextPoll = DateTimeOffset.MinValue;
        while (!stop.IsCancellationRequested)
        {
            if (inventory is not null) {
                try { report(await inventory(stop)); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { return false; }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
                    System.Text.Json.JsonException or CryptographicException or HttpRequestException or OperationCanceledException or
                    ArgumentException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
                { report("inventory_unavailable"); }
            }
            try
            {
                if (pending())
                {
                    string outcome = await reconcile(stop); report(outcome);
                    if (outcome == "recovery_handoff_started") return true;
                }
                else
                {
                    if (renew is not null) await renew(stop);
                    if (renew is null || DateTimeOffset.UtcNow >= nextPoll) {
                        nextPoll = DateTimeOffset.UtcNow.Add(interval);
                        // Refuse before reserving an order or downloading a package if maintenance is unavailable.
                        beforePoll?.Invoke();
                        using var prepared = await poll(stop);
                        handoff(prepared); report("handoff_started"); return true;
                    }
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return false; }
            catch (NoUpdateAvailableException) { report("no_update_available"); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
                System.Text.Json.JsonException or CryptographicException or HttpRequestException or OperationCanceledException or
                ArgumentException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
            {
                string detail = error is InvalidDataException ? error.Message :
                    error is HttpRequestException http && http.StatusCode is not null ? http.StatusCode.ToString()! :
                    $"0x{error.HResult:X8}";
                detail = new string(detail.Where(c => !char.IsControl(c)).Take(160).ToArray());
                report($"poll_or_handoff_unavailable:{error.GetType().Name}:{detail}");
            }
            try { await delay(renew is null || interval <= TimeSpan.FromSeconds(60) ? interval : TimeSpan.FromSeconds(60), stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return false; }
        }
        return false;
    }

    internal static async Task RunPollingAsync(Func<CancellationToken, Task> poll, TimeSpan interval,
        Action<string> report, Func<TimeSpan, CancellationToken, Task> delay, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try { await poll(stop); report("package_checked_not_installed"); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
                System.Text.Json.JsonException or CryptographicException or HttpRequestException or OperationCanceledException or ArgumentException or System.Security.SecurityException)
            { report("poll_unavailable"); }
            try { await delay(interval, stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
        }
    }

    internal static X509Certificate2 OpenCertificate(string sha256)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        X509Certificate2? selected = null;
        try
        {
            var matches = certificates.Cast<X509Certificate2>().Where(c =>
                string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256), sha256, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (matches.Length != 1 || !matches[0].HasPrivateKey) throw new InvalidDataException("Identité cliente indisponible ou ambiguë");
            selected = matches[0];
            ValidateClientCertificate(selected);
            var result = selected; selected = null;
            foreach (var certificate in certificates.Cast<X509Certificate2>()) if (!ReferenceEquals(certificate, result)) certificate.Dispose();
            return result;
        }
        catch
        {
            foreach (var certificate in certificates.Cast<X509Certificate2>()) certificate.Dispose();
            throw;
        }
    }

    internal static void ValidateClientCertificate(X509Certificate2 certificate)
    {
        if (!certificate.HasPrivateKey || !certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e =>
            e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.2")))
            throw new InvalidDataException("Identité ou usage client TLS absent");
        using var chain = new X509Chain();
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
        if (!chain.Build(certificate)) throw new InvalidDataException("Chaîne cliente invalide ou révocation indisponible");
    }
}
