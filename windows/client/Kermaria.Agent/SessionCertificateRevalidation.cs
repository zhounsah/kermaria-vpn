using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal interface IPeriodicRevocationTransport
{
    Task RevalidateAsync(CancellationToken stop);
}

// Public DER only: a timed-out native check never retains a transport, socket,
// private key or the caller's disposable certificate handles.
internal sealed class SessionCertificateSnapshot : IDisposable
{
    internal X509Certificate2 Client { get; }
    internal X509Certificate2 Server { get; }
    internal X509Certificate2 Issuer { get; }
    private SessionCertificateSnapshot(X509Certificate2 client, X509Certificate2 server, X509Certificate2 issuer)
    { Client = client; Server = server; Issuer = issuer; }

    internal static SessionCertificateSnapshot Copy(X509Certificate2 client, X509Certificate2 server, X509Certificate2 issuer)
    {
        X509Certificate2? c = null, s = null, i = null;
        try
        {
            c = X509CertificateLoader.LoadCertificate(client.RawData);
            s = X509CertificateLoader.LoadCertificate(server.RawData);
            i = X509CertificateLoader.LoadCertificate(issuer.RawData);
            return new(c, s, i);
        }
        catch { c?.Dispose(); s?.Dispose(); i?.Dispose(); throw; }
    }
    public void Dispose()
    {
        try { Client.Dispose(); }
        finally { try { Server.Dispose(); } finally { Issuer.Dispose(); } }
    }
}

internal static class SessionCertificateRevalidation
{
    // Native chain calls cannot be cancelled. Keep their slots until they really
    // finish, including after the caller has stopped its session on timeout.
    private static readonly SemaphoreSlim Workers = new(4, 4);
    internal static Task CheckAsync(X509Certificate2 client, X509Certificate2 server, X509Certificate2 issuer,
        CandidateVpnRevocation? fresh, CancellationToken stop) =>
        RunOwnedAsync(client, server, issuer, async (snapshot, cancellation) =>
        {
            cancellation.ThrowIfCancellationRequested();
            QuicTransportActive.ValidateCertificate(snapshot.Client, snapshot.Issuer, "1.3.6.1.5.5.7.3.2");
            cancellation.ThrowIfCancellationRequested();
            QuicTransportActive.ValidateCertificate(snapshot.Server, snapshot.Issuer, "1.3.6.1.5.5.7.3.1");
            cancellation.ThrowIfCancellationRequested();
            if (fresh is not null)
                await fresh.CheckAsync(snapshot.Client, snapshot.Server, snapshot.Issuer, cancellation).ConfigureAwait(false);
        }, stop);

    internal static async Task RunOwnedAsync(X509Certificate2 client, X509Certificate2 server, X509Certificate2 issuer,
        Func<SessionCertificateSnapshot, CancellationToken, Task> validate, CancellationToken stop, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(validate);
        var budget = timeout ?? TimeSpan.FromSeconds(10);
        if (budget <= TimeSpan.Zero || budget > TimeSpan.FromSeconds(30)) throw new ArgumentOutOfRangeException(nameof(timeout));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(budget);
        try
        {
            await Workers.WaitAsync(deadline.Token).ConfigureAwait(false);
            SessionCertificateSnapshot? owned = null;
            CancellationTokenSource? jobStop = null;
            Task job;
            try
            {
                owned = SessionCertificateSnapshot.Copy(client, server, issuer);
                jobStop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
                var snapshot = owned;
                var workerStop = jobStop;
                // Do not pass a scheduling token: even a cancelled queued job
                // must execute its finally and release its own handles and slot.
                job = Task.Run(async () =>
                {
                    try
                    {
                        workerStop.Token.ThrowIfCancellationRequested();
                        await validate(snapshot, workerStop.Token).ConfigureAwait(false);
                        workerStop.Token.ThrowIfCancellationRequested();
                    }
                    finally
                    {
                        try { snapshot.Dispose(); }
                        finally { try { workerStop.Dispose(); } finally { Workers.Release(); } }
                    }
                });
            }
            catch { owned?.Dispose(); jobStop?.Dispose(); Workers.Release(); throw; }
            // Observe faults even if this caller has already left on timeout.
            _ = job.ContinueWith(static completed => { _ = completed.Exception; }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            await job.WaitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("Délai de revalidation de session dépassé", error); }
    }
}
