using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Update;

// Service-independent worker. It reports only what this process has observed.
public static class UpdateWorker
{
    public static async Task RunAsync(string directory, Action<string> report, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var config = UpdateServiceConfiguration.Load(directory);
                using var metadataKey = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
                using var packageKey = UpdateServiceConfiguration.ImportKey(config.PackagePublicKey);
                using var certificate = OpenCertificate(config.ClientCertificateSha256);
                var origin = new Uri(config.Origin);
                var binding = ReplayJournal.Binding(config.ClientId, origin, metadataKey.ExportSubjectPublicKeyInfo());
                using var journal = new ReplayJournal(directory, binding);
                using var coordinator = new UpdateCoordinator(certificate, journal, directory, config.ClientId,
                    origin, new Uri(config.Endpoint), metadataKey, packageKey, config.CodeSignerCertificateSha256);
                await RunPollingAsync(async token =>
                {
                    ValidateClientCertificate(certificate);
                    using var prepared = await coordinator.PollAsync(token);
                }, TimeSpan.FromSeconds(config.PollIntervalSeconds), report, Task.Delay, stop);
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

    private static X509Certificate2 OpenCertificate(string sha256)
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
