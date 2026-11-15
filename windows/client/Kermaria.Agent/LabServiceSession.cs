using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// LAB_ONLY, opt-in and single attempt. The service's machine environment and
// certificate stores must be writable only by trusted administrators.
internal sealed record LabServiceSettings(
    AuthorizedSessionProfileLab Profile, IPEndPoint Local, IPEndPoint Remote,
    string ServerName, byte[] RootSha256, byte[] ClientSha256,
    bool PresenceProbeEnabled = false, bool ActiveTrialEnabled = false, IPEndPoint[]? TlsEndpoints = null,
    string Scope = TransportScopeLab.Lab, string DriverIdentity = DriverControlIdentityLab.Lab)
{
    internal static LabServiceSettings? Read(Func<string, string?> get)
    {
        ArgumentNullException.ThrowIfNull(get);
        string? enabled = get("KVPN_LAB_SESSION_ENABLED");
        if (enabled is null)
        {
            string[] fields = ["LOCAL_IP", "REMOTE_IP", "REMOTE_PORT", "LUID", "INSTANCE_ID", "MAC",
                "ORGANIZATION", "HUB", "PORT", "VLAN", "SERVER_NAME", "ROOT_SHA256", "CLIENT_SHA256", "PRESENCE_PROBE", "ACTIVE_TRIAL",
                "DEPLOYMENT_SCOPE", "DRIVER_IDENTITY"];
            if (fields.Any(name => get("KVPN_LAB_SESSION_" + name) is not null))
                throw new InvalidDataException("Configuration LAB_ONLY présente sans activation explicite");
            return null;
        }
        if (enabled != "LAB_ONLY") throw new InvalidDataException("Activation LAB_ONLY invalide");
        var probe = get("KVPN_LAB_SESSION_PRESENCE_PROBE");
        var active = get("KVPN_LAB_SESSION_ACTIVE_TRIAL");
        if (probe is not null && probe != "LAB_ONLY")
            throw new InvalidDataException("Sonde de présence LAB_ONLY invalide");
        if ((active is not null && active != "LAB_ONLY") || (active is not null && probe is not null))
            throw new InvalidDataException("Admission LAB_ONLY invalide ou conflictuelle");
        string Required(string name) => get("KVPN_LAB_SESSION_" + name) is { Length: > 0 } value && value.Length <= 253
            ? value : throw new InvalidDataException("Configuration LAB_ONLY incomplète");
        byte[] Hex(string name, int length)
        {
            var raw = Required(name);
            if (raw.Length != length * 2 || !raw.All(Uri.IsHexDigit)) throw new InvalidDataException("Identité LAB_ONLY invalide");
            return Convert.FromHexString(raw);
        }
        if (!IPAddress.TryParse(Required("LOCAL_IP"), out var local) ||
            !IPAddress.TryParse(Required("REMOTE_IP"), out var remote) ||
            !ushort.TryParse(Required("REMOTE_PORT"), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0 ||
            !ulong.TryParse(Required("LUID"), NumberStyles.None, CultureInfo.InvariantCulture, out var luid) || luid == 0)
            throw new InvalidDataException("Adresse ou interface LAB_ONLY invalide");
        var localEndpoint = new IPEndPoint(local, 0); var remoteEndpoint = new IPEndPoint(remote, port);
        // Absent scope stays LAB_ONLY: an older profile never widens the transport.
        string scope = get("KVPN_LAB_SESSION_DEPLOYMENT_SCOPE") ?? TransportScopeLab.Lab;
        if (!TransportScopeLab.Valid(scope)) throw new InvalidDataException("Périmètre de déploiement inconnu");
        // Only legacy LAB_ONLY settings may omit the package identity. A
        // production transport scope never implicitly chooses a driver.
        string? driverIdentity = get("KVPN_LAB_SESSION_DRIVER_IDENTITY");
        if (driverIdentity is null && scope == TransportScopeLab.Lab) driverIdentity = DriverControlIdentityLab.Lab;
        _ = DriverControlIdentityLab.DevicePath(driverIdentity);
        if (!QuicTransportLab.IsAllowedPair(localEndpoint, remoteEndpoint, scope))
            throw new InvalidDataException("Réseau refusé pour ce périmètre");
        if (!uint.TryParse(Required("PORT"), NumberStyles.None, CultureInfo.InvariantCulture, out var accessPort) || accessPort == 0 ||
            !ushort.TryParse(Required("VLAN"), NumberStyles.None, CultureInfo.InvariantCulture, out var vlan) || vlan is < 1 or > 4094)
            throw new InvalidDataException("Port ou VLAN LAB_ONLY invalide");
        var profile = new AuthorizedSessionProfileLab(luid, Hex("INSTANCE_ID", 16), Hex("MAC", 6), Required("ORGANIZATION"), Required("HUB"), accessPort, vlan);
        return new(profile, localEndpoint, remoteEndpoint, Required("SERVER_NAME"), Hex("ROOT_SHA256", 32), Hex("CLIENT_SHA256", 32),
            probe == "LAB_ONLY", active == "LAB_ONLY", null, scope, driverIdentity!);
    }
}

internal sealed class LabServiceCertificates : IDisposable
{
    internal X509Certificate2 Root { get; }
    internal X509Certificate2 Client { get; }
    private LabServiceCertificates(X509Certificate2 root, X509Certificate2 client) { Root = root; Client = client; }

    internal static X509Certificate2 Find(StoreName name, byte[] expected, bool requirePrivateKey)
    {
        using var store = new X509Store(name, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2? selected = null;
        try
        {
            foreach (var candidate in store.Certificates)
            {
                using (candidate)
                {
                    if (!CryptographicOperations.FixedTimeEquals(candidate.GetCertHash(HashAlgorithmName.SHA256), expected)) continue;
                    if(name==StoreName.Root&&selected is not null&&selected.RawData.AsSpan().SequenceEqual(candidate.RawData))continue;
                    if (selected is not null || (requirePrivateKey && !candidate.HasPrivateKey))
                        throw new InvalidDataException("Certificat LAB_ONLY ambigu ou sans clé privée");
                    // Copy the native certificate context while retaining its key provider.
                    selected = new X509Certificate2(candidate);
                }
            }
            return selected ?? throw new InvalidDataException("Certificat LAB_ONLY introuvable");
        }
        catch { selected?.Dispose(); throw; }
    }
    internal static LabServiceCertificates Open(LabServiceSettings settings)
    {
        var root = Find(StoreName.Root, settings.RootSha256, requirePrivateKey: false);
        try
        {
            var client = Find(StoreName.My, settings.ClientSha256, requirePrivateKey: true);
            try { ValidateIdentities(root, client, DateTime.UtcNow); return new(root, client); }
            catch { client.Dispose(); throw; }
        }
        catch { root.Dispose(); throw; }
    }
    internal static void ValidateIdentities(X509Certificate2 root, X509Certificate2 client, DateTime now,
        X509RevocationMode revocationMode = X509RevocationMode.Online)
    {
        if (now < root.NotBefore.ToUniversalTime() || now >= root.NotAfter.ToUniversalTime() ||
            now < client.NotBefore.ToUniversalTime() || now >= client.NotAfter.ToUniversalTime() ||
            !root.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) ||
            client.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) ||
            !client.HasPrivateKey ||
            !client.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(x =>
                x.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2")))
            throw new InvalidDataException("Identité de certificat LAB_ONLY invalide");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = revocationMode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.VerificationTime = now;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(3);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        if (!chain.Build(client) || chain.ChainElements.Count < 2 ||
            !chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData))
            throw new InvalidDataException("Chaîne client LAB_ONLY non fiable ou révocation indisponible");
    }
    public void Dispose() { Client.Dispose(); Root.Dispose(); }
}

internal static class LabServiceSession
{
    // On deferred drain, the caller receives failure promptly but certificates
    // remain alive until the control handle and QUIC transport finish cleanup.
    internal static async Task WithRetainedResourceAsync(IDisposable resource, Func<Task> work, Action<string> report)
    {
        ArgumentNullException.ThrowIfNull(resource); ArgumentNullException.ThrowIfNull(work);
        IDisposable? owned = resource;
        try { await work().ConfigureAwait(false); }
        catch (ReadinessDrainPendingException error)
        {
            var retained = owned ?? throw new InvalidOperationException("Ressource déjà transférée"); owned = null;
            _ = error.Completion.ContinueWith(task => {
                _ = task.Exception;
                try { retained.Dispose(); }
                catch { try { report("certificates_release_failed"); } catch { } }
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            report("certificates_retained_until_session_cleanup");
            throw;
        }
        finally { owned?.Dispose(); }
    }
    internal static async Task RunOnceAsync(LabServiceSettings settings, Action<string> report, CancellationToken stop, Action<AcceptedSessionLab>? accepted = null)
    {
        try
        {
            var certificates = LabServiceCertificates.Open(settings);
            await WithRetainedResourceAsync(certificates, async () => {
                var binding = new FrameBridgeBinding("pending", settings.Profile.Organization, settings.Profile.Hub, "pending", 1);
                var options = new QuicTransportOptionsLab(settings.Local, settings.Remote, settings.ServerName,
                    certificates.Root, certificates.Client, binding, settings.TlsEndpoints, settings.Scope, settings.DriverIdentity);
                _ = await (settings.ActiveTrialEnabled
                    ? SessionOrchestratorLab.RunActiveTrialAsync(settings.Profile, options, stop, report, accepted)
                    : settings.PresenceProbeEnabled
                        ? SessionOrchestratorLab.RunPresenceProbeAsync(settings.Profile, options, stop, report)
                        : SessionOrchestratorLab.RunAsync(settings.Profile, options, stop, report)).ConfigureAwait(false);
                throw new InvalidOperationException("Pompe LAB_ONLY terminée sans arrêt demandé");
            }, report).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { report("cancelled"); throw; }
        catch { report("failed"); throw; }
    }
}

// Inventory remains the long-lived service task. A configured session has one
// attempt; its failure fails the service and cancellation drains both workers.
internal static class LabServiceSupervisor
{
    internal static async Task RunAsync(LabServiceSettings? settings, Func<CancellationToken, Task> inventory,
        Func<LabServiceSettings, CancellationToken, Task> session, CancellationToken stop,
        Task? failureSignal = null, TimeSpan? failureDrainTimeout = null, Action<string>? report = null)
    {
        var drainTimeout = failureDrainTimeout ?? TimeSpan.FromSeconds(2);
        if (drainTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(failureDrainTimeout));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(stop);
        Task inventoryTask = inventory(cancel.Token);
        Task? sessionTask = null;
        try
        {
            if (settings is not null)
            {
                // The driver calls are synchronous; never block the SCM startup thread.
                sessionTask = Task.Run(() => session(settings, cancel.Token), CancellationToken.None);
                var first = failureSignal is null
                    ? await Task.WhenAny(inventoryTask, sessionTask).ConfigureAwait(false)
                    : await Task.WhenAny(inventoryTask, sessionTask, failureSignal).ConfigureAwait(false);
                if (first == failureSignal)
                {
                    throw new IOException("Révocation LAB_ONLY non confirmée dans le délai");
                }
                // An unexpected inventory or session exit must not wait
                // forever for the other task either.
                await first.ConfigureAwait(false);
                stop.ThrowIfCancellationRequested();
                throw new InvalidOperationException(first == sessionTask
                    ? "Session LAB_ONLY arrêtée sans demande d'arrêt"
                    : "Inventaire LAB_ONLY arrêté sans demande d'arrêt");
            }
            var stopped = Task.Delay(Timeout.Infinite, stop);
            if (await Task.WhenAny(inventoryTask, stopped).ConfigureAwait(false) == stopped)
                stop.ThrowIfCancellationRequested();
            await inventoryTask.ConfigureAwait(false);
        }
        finally
        {
            cancel.Cancel();
            var draining = sessionTask is null ? inventoryTask : Task.WhenAll(inventoryTask, sessionTask);
            if (await Task.WhenAny(draining, Task.Delay(drainTimeout)).ConfigureAwait(false) != draining)
            {
                // The tasks continue owning their resources after the supervisor returns.
                _ = draining.ContinueWith(t => _ = t.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                var pending = new List<string>();
                if (!inventoryTask.IsCompleted) pending.Add("inventory");
                if (sessionTask is { IsCompleted: false }) pending.Add("session");
                report?.Invoke("supervisor_drain_unconfirmed pending=" + string.Join(",", pending));
                throw new IOException("Drainage du superviseur LAB_ONLY non confirmé");
            }
            try { await draining.ConfigureAwait(false); } catch { }
        }
    }
}
