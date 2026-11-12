using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;

namespace Kermaria.NativeVpn.Ras;

public static class WindowsRasEngine
{
    internal static bool IsConnectivityLoss(NativeDialStatus status) => status.ConnectionError == 0 &&
        (status.Error is 6 or 1168 || status.Error == 0 && status.State == 0x2001);
    // En cas de fermeture ambiguë, conserver handle, rappel, verrou et PBK.
    private static readonly ConcurrentBag<object> Quarantined = new();

    public static async Task<INativeSession> StartAsync(RasConfiguration configuration,
        INativeAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(authorization);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        authorization.Check();
        cancellationToken.ThrowIfCancellationRequested();
        if (!RasProfileValidator.ValidRequest(configuration)) throw new ArgumentException("Configuration RAS invalide.", nameof(configuration));
        string id = configuration.CampaignId.ToString("N");
        static bool ContainsId(string value, string id) => value.Replace("-", "", StringComparison.Ordinal).Contains(id, StringComparison.OrdinalIgnoreCase);
        if (!ContainsId(configuration.EntryName, id) || !ContainsId(Path.GetFileNameWithoutExtension(configuration.PhonebookPath), id))
            throw new ArgumentException("Le nom de l'entrée et du PBK doivent contenir le GUID unique de campagne.", nameof(configuration));
        var trustedSids = configuration.TrustedSids.ToArray();
        var secret = configuration.Password?.Copy();
        configuration = new RasConfiguration
        {
            PhonebookPath = configuration.PhonebookPath, PhonebookSha256 = configuration.PhonebookSha256,
            EntryName = configuration.EntryName, EntryId = configuration.EntryId, CampaignId = configuration.CampaignId, ServerName = configuration.ServerName,
            Protocol = configuration.Protocol, TrustedSids = trustedSids,
            Authentication = configuration.Authentication, UserName = configuration.UserName, Domain = configuration.Domain,
            Password = secret, ExpectedPeerCertificateThumbprint = configuration.ExpectedPeerCertificateThumbprint,
            DialTimeout = configuration.DialTimeout, TeardownTimeout = configuration.TeardownTimeout, PollInterval = configuration.PollInterval
        };
        Semaphore semaphore;
        try { semaphore = new Semaphore(1, 1, @"Global\KermariaVPN-Ras-Campaign-v1"); }
        catch { secret?.Dispose(); throw; }
        bool acquired = false;
        bool transferred = false;
        RasProfileLease? profile = null;
        try
        {
            var watch = Stopwatch.StartNew();
            while (!(acquired = semaphore.WaitOne(0)))
            {
                authorization.Check();
                cancellationToken.ThrowIfCancellationRequested();
                if (watch.Elapsed >= configuration.DialTimeout) throw new TimeoutException("Verrou RAS indisponible.");
                await Task.Delay(100, cancellationToken).ConfigureAwait(false);
            }
            authorization.Check();
            profile = RasProfileLease.Open(configuration, cancellationToken);
            authorization.Check();
            if (configuration.Protocol == RasVpnProtocol.L2tp)
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\RasMan\Parameters")
                    ?? throw new InvalidOperationException("Paramètres RasMan illisibles.");
                object? value = key.GetValue("ProhibitIpSec");
                if (value is not null && (value is not int flag || flag != 0))
                    throw new InvalidOperationException("Politique IPsec automatique désactivée ou illisible.");
            }
            if (RasNativeAdapter.HasExistingConnection(configuration.EntryName, configuration.EntryId))
                throw new InvalidOperationException("Une connexion RAS préexistante utilise cette entrée.");
            var resources = new RasResources(profile, semaphore, secret);
            profile = null;
            acquired = false;
            transferred = true;
            return await StartCoreAsync(configuration, authorization, new RasNativeAdapter(), resources,
                ObserveWindows, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            profile?.Dispose();
            if (acquired) semaphore.Release();
            if (!transferred) semaphore.Dispose();
            if (!transferred) secret?.Dispose();
        }
    }

    private static NativeObservation ObserveWindows(RasConfiguration c, IRasDialDriver driver, nint handle)
    {
        var status = driver.Status(handle);
        bool projected = driver.TryProjection(handle, c.Protocol, out var projection);
        // A lost established handle/disconnected state is a connectivity failure.
        // Authentication errors and unproved IPsec remain non-retryable below.
        if (IsConnectivityLoss(status))
            throw new IOException("Connexion RAS interrompue");
        if (status.Error != 0 || status.ConnectionError != 0 || status.State != 0x2000 ||
            status.LocalEndpoint is null || status.RemoteEndpoint is null || !projected)
        {
            string detail = driver is RasNativeAdapter native ? native.StatusDiagnostic + ";" + native.ProjectionDiagnostic + ";" + native.NoticeDiagnostic : "fixture";
            throw new InvalidOperationException("État ou projection RAS non vérifiable : " + detail);
        }
        var nic = RasWindowsEvidence.FindInterface(projection.LocalAddress);
        if (nic is null) throw new InvalidOperationException("Interface VPN absente, ambiguë ou route par défaut présente.");
        if (c.Protocol == RasVpnProtocol.L2tp && !RasWindowsEvidence.HasL2tpIpsecSa(status.LocalEndpoint, status.RemoteEndpoint,
            c.ExpectedPeerCertificateThumbprint!))
            throw new InvalidOperationException("SA IPsec L2TP non prouvée.");
        return new(c.Protocol == RasVpnProtocol.Ikev2 ? NativeProtocolIds.Ikev2 : NativeProtocolIds.L2tpIpsec, true, nic.Value.Index,
            projection.LocalAddress.ToString(), nic.Value.Tx, nic.Value.Rx, null, "connecté");
    }

    internal static async Task<INativeSession> StartCoreAsync(RasConfiguration c, INativeAuthorization auth,
        IRasDialDriver driver, IDisposable resources, Func<RasConfiguration, IRasDialDriver, nint, NativeObservation> observer,
        CancellationToken cancellationToken)
    {
        var session = new RasSession(c, auth, driver, resources, observer);
        Task<NativeDialResult>? pending = null;
        bool late = false;
        try
        {
            auth.Check();
            cancellationToken.ThrowIfCancellationRequested();
            pending = driver.StartAsync(c);
            NativeDialResult start;
            try { start = await pending.WaitAsync(c.DialTimeout, cancellationToken).ConfigureAwait(false); }
            catch (Exception e) when (e is OperationCanceledException or TimeoutException)
            {
                // Le retour natif peut arriver après le délai. Ne pas perdre le handle.
                Quarantined.Add(session);
                late = true;
                _ = ReapLateAsync(pending, session);
                throw;
            }
            session.SetHandle(start.Handle);
            if (start.Handle == 0)
            {
                session.ReleaseWithoutHandle();
                throw new InvalidOperationException($"RasDial sans handle ({start.Error}).");
            }
            if (start.Error != 0) throw new InvalidOperationException($"RasDial a échoué ({start.Error}).");
            var timer = Stopwatch.StartNew();
            while (true)
            {
                auth.Check();
                cancellationToken.ThrowIfCancellationRequested();
                var status = driver.Status(start.Handle);
                if (status.Error is 6 or 1168 && status.ConnectionError == 0 &&
                    driver.AwaitingStatusPublication(start.Handle))
                {
                    // Callback-bound negotiation, bounded by the original dial deadline.
                    // A connected/error/paused/disconnected callback closes this path forever.
                    if (timer.Elapsed >= c.DialTimeout) throw new TimeoutException("Publication du statut RAS non confirmée.");
                    await Task.Delay(c.PollInterval, cancellationToken).ConfigureAwait(false);
                    continue;
                }
                if (status.Error != 0 || status.ConnectionError != 0)
                    throw new InvalidOperationException($"Connexion RAS en erreur ({status.Error}/{status.ConnectionError}) : " + (driver is RasNativeAdapter native ? native.StatusDiagnostic + ";" + native.NoticeDiagnostic : "fixture"));
                if (status.State == 0x2000)
                {
                    var remaining = c.DialTimeout - timer.Elapsed;
                    if (remaining <= TimeSpan.Zero) throw new TimeoutException("Délai de validation RAS dépassé.");
                    var verification = Task.Run(() => observer(c, driver, start.Handle));
                    NativeObservation observation;
                    try { observation = await verification.WaitAsync(remaining, cancellationToken).ConfigureAwait(false); }
                    catch (Exception e) when (e is OperationCanceledException or TimeoutException)
                    {
                        // Ne pas fermer le handle pendant que la lecture native est encore active.
                        late = true;
                        Quarantined.Add(session);
                        _ = ReapAfterObservationAsync(verification, session);
                        throw;
                    }
                    if (!observation.Negotiated)
                        throw new InvalidOperationException("Négociation RAS non prouvée.");
                    auth.Check();
                    return session;
                }
                if (timer.Elapsed >= c.DialTimeout) throw new TimeoutException("Délai de connexion RAS dépassé.");
                await Task.Delay(c.PollInterval, cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            if (!late)
            {
                try { await session.DisposeAsync().ConfigureAwait(false); }
                catch { Quarantined.Add(session); throw; }
            }
            throw;
        }
    }

    private static async Task ReapLateAsync(Task<NativeDialResult> pending, RasSession session)
    {
        try
        {
            var result = await pending.ConfigureAwait(false);
            session.SetHandle(result.Handle);
            if (result.Handle == 0) session.ReleaseWithoutHandle();
            else await session.DisposeAsync().ConfigureAwait(false);
        }
        catch { Quarantined.Add(session); }
    }

    private static async Task ReapAfterObservationAsync(Task<NativeObservation> pending, RasSession session)
    {
        try { await pending.ConfigureAwait(false); } catch { }
        try { await session.DisposeAsync().ConfigureAwait(false); }
        catch { Quarantined.Add(session); }
    }

    private sealed class RasResources(IDisposable profile, Semaphore semaphore, IDisposable? secret) : IDisposable
    {
        public void Dispose() { profile.Dispose(); secret?.Dispose(); semaphore.Release(); semaphore.Dispose(); }
    }

    private sealed class RasSession(RasConfiguration configuration, INativeAuthorization authorization,
        IRasDialDriver driver, IDisposable resources,
        Func<RasConfiguration, IRasDialDriver, nint, NativeObservation> observer) : INativeSession
    {
        private readonly SemaphoreSlim gate = new(1, 1);
        private nint handle;
        private bool released;

        internal void SetHandle(nint value) => handle = value;
        internal void ReleaseWithoutHandle()
        {
            if (released) return;
            driver.ReleaseAfterConfirmedTeardown();
            resources.Dispose();
            released = true;
        }

        public async Task<NativeObservation> ObserveAsync(CancellationToken cancellationToken)
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            bool transferred = false;
            try
            {
                if (released || handle == 0) throw new ObjectDisposedException(nameof(RasSession));
                authorization.Check();
                cancellationToken.ThrowIfCancellationRequested();
                var pending = Task.Run(() => observer(configuration, driver, handle));
                NativeObservation value;
                try { value = await pending.WaitAsync(configuration.DialTimeout, cancellationToken).ConfigureAwait(false); }
                catch (Exception e) when (e is OperationCanceledException or TimeoutException)
                {
                    transferred = true;
                    Quarantined.Add(this);
                    _ = FinishObservationAndCloseAsync(pending);
                    throw;
                }
                authorization.Check();
                return value;
            }
            finally { if (!transferred) gate.Release(); }
        }

        private async Task FinishObservationAndCloseAsync(Task<NativeObservation> pending)
        {
            try { await pending.ConfigureAwait(false); } catch { }
            finally { gate.Release(); }
            try { await DisposeAsync().ConfigureAwait(false); }
            catch { Quarantined.Add(this); }
        }

        public async ValueTask DisposeAsync()
        {
            if (!await gate.WaitAsync(configuration.TeardownTimeout).ConfigureAwait(false))
            {
                Quarantined.Add(this);
                throw new InvalidOperationException("Fermeture RAS ambiguë : observation encore active.");
            }
            try
            {
                if (released) return;
                if (handle == 0) { ReleaseWithoutHandle(); return; }
                uint hangup = driver.HangUp(handle);
                var timer = Stopwatch.StartNew();
                while (timer.Elapsed < configuration.TeardownTimeout)
                {
                    var status = driver.Status(handle);
                    if (status.Error == 6) { handle = 0; ReleaseWithoutHandle(); return; }
                    await Task.Delay(configuration.PollInterval).ConfigureAwait(false);
                }
                Quarantined.Add(this);
                throw new InvalidOperationException($"Fermeture RAS non confirmée ({hangup}).");
            }
            finally { gate.Release(); }
        }
    }
}
