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
    string ServerName, byte[] RootSha256, byte[] ClientSha256)
{
    internal static LabServiceSettings? Read(Func<string, string?> get)
    {
        ArgumentNullException.ThrowIfNull(get);
        string? enabled = get("KVPN_LAB_SESSION_ENABLED");
        if (enabled is null)
        {
            string[] fields = ["LOCAL_IP", "REMOTE_IP", "REMOTE_PORT", "LUID", "INSTANCE_ID", "MAC",
                "ORGANIZATION", "HUB", "SERVER_NAME", "ROOT_SHA256", "CLIENT_SHA256"];
            if (fields.Any(name => get("KVPN_LAB_SESSION_" + name) is not null))
                throw new InvalidDataException("Configuration LAB_ONLY présente sans activation explicite");
            return null;
        }
        if (enabled != "LAB_ONLY") throw new InvalidDataException("Activation LAB_ONLY invalide");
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
        if (!QuicTransportLab.IsLabPair(localEndpoint, remoteEndpoint)) throw new InvalidDataException("Réseau LAB_ONLY refusé");
        var profile = new AuthorizedSessionProfileLab(luid, Hex("INSTANCE_ID", 16), Hex("MAC", 6), Required("ORGANIZATION"), Required("HUB"));
        return new(profile, localEndpoint, remoteEndpoint, Required("SERVER_NAME"), Hex("ROOT_SHA256", 32), Hex("CLIENT_SHA256", 32));
    }
}

internal sealed class LabServiceCertificates : IDisposable
{
    internal X509Certificate2 Root { get; }
    internal X509Certificate2 Client { get; }
    private LabServiceCertificates(X509Certificate2 root, X509Certificate2 client) { Root = root; Client = client; }

    private static X509Certificate2 Find(StoreName name, byte[] expected, bool requirePrivateKey)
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
        try { return new(root, Find(StoreName.My, settings.ClientSha256, requirePrivateKey: true)); }
        catch { root.Dispose(); throw; }
    }
    public void Dispose() { Client.Dispose(); Root.Dispose(); }
}

internal static class LabServiceSession
{
    internal static async Task RunOnceAsync(LabServiceSettings settings, Action<string> report, CancellationToken stop)
    {
        try
        {
            using var certificates = LabServiceCertificates.Open(settings);
            var binding = new FrameBridgeBinding("pending", settings.Profile.Organization, settings.Profile.Hub, "pending", 1);
            var options = new QuicTransportOptionsLab(settings.Local, settings.Remote, settings.ServerName,
                certificates.Root, certificates.Client, binding);
            _ = await SessionOrchestratorLab.RunAsync(settings.Profile, options, stop, report).ConfigureAwait(false);
            throw new InvalidOperationException("Pompe LAB_ONLY terminée sans arrêt demandé");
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
            await inventoryTask.ConfigureAwait(false);
        }
        finally
        {
            cancel.Cancel();
            if (sessionTask is not null)
            {
                var draining = Task.WhenAll(inventoryTask, sessionTask);
                if (await Task.WhenAny(draining, Task.Delay(drainTimeout)).ConfigureAwait(false) != draining)
                {
                    // Both tasks retain their own resources until they return.
                    _ = draining.ContinueWith(t => _ = t.Exception, CancellationToken.None,
                        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                    report?.Invoke("supervisor_drain_unconfirmed pending=" +
                        (inventoryTask.IsCompleted ? "" : "inventory,") + (sessionTask.IsCompleted ? "" : "session"));
                    throw new IOException("Drainage du superviseur LAB_ONLY non confirmé");
                }
                else { try { await draining.ConfigureAwait(false); } catch { } }
            }
            else
            {
                try { await inventoryTask.ConfigureAwait(false); } catch { }
                if (sessionTask is not null) { try { await sessionTask.ConfigureAwait(false); } catch { } }
            }
        }
    }
}
