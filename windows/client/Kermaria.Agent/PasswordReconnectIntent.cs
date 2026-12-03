using System.Net.Sockets;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// Only the owner of the verified physical binding may emit this after it
// observes that binding absent and has completed a safe session teardown.
internal sealed class PasswordReconnectPhysicalNetworkLostException() : IOException("Physical transport binding lost");
// Intermediate signals are not retryable until all task and resource cleanup
// has succeeded. A remote EOF alone may also mean revocation.
internal sealed class PasswordReconnectPhysicalLossObservedException(Exception? cause = null) : IOException("Physical transport binding absent", cause);
internal sealed class PasswordReconnectTransportClosedException(Exception? cause = null) : IOException("VPN transport closed", cause);
internal sealed class PasswordReconnectPhysicalRouteUnavailableException(SocketException cause) : IOException("Physical transport route unavailable", cause);
internal sealed class PasswordReconnectExplicitBindingUnavailableException() : IOException("Explicit physical transport binding unavailable");

internal static class PasswordReconnectEthernetLifetime
{
    internal static async Task RunWithPhysicalWatchAsync(Func<Task> run, CancellationTokenSource sessionStop,
        Func<bool> physicalUnavailable, TimeSpan interval)
    {
        using var physicalStop = new CancellationTokenSource();
        Task watch = ActiveEthernetSession.WatchPhysicalBindingAsync(physicalUnavailable, physicalStop.Token, interval);
        Task cancelSession = ActiveEthernetSession.CancelOnWatchTermination(watch, sessionStop);
        Task? running = null;
        var failures = new FrameBridgeFailures();
        try
        {
            ActiveEthernetSession.RequireTapWatch(watch, sessionStop.Token);
            running = run();
            await await Task.WhenAny(running, watch).ConfigureAwait(false);
        }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            try { sessionStop.Cancel(); } catch (Exception error) { failures.Add(error); }
            if (running is not null) await failures.DrainAsync(running);
            try { physicalStop.Cancel(); } catch (Exception error) { failures.Add(error); }
            await failures.DrainAsync(watch, cancelSession);
        }
        failures.ThrowIfAny();
    }
    internal static async Task RunAsync(Func<Task> run, Func<ValueTask> closeTransport, Func<ValueTask> closeDevice,
        Func<bool> physicalUnavailable, CancellationToken stop)
    {
        var failures = new FrameBridgeFailures();
        Exception? runFailure = null;
        bool cleanupFailed = false, physicalObserved = false, probeFailed = false;
        try { await run().ConfigureAwait(false); } catch (Exception error) { runFailure = error; failures.Add(error); }
        var causes = runFailure is AggregateException aggregate ? aggregate.Flatten().InnerExceptions.ToArray() :
            runFailure is null ? [] : new[] { runFailure };
        bool onlyPhysical = causes.Length > 0 && causes.All(error => error is PasswordReconnectPhysicalLossObservedException or PasswordReconnectTransportClosedException);
        if (onlyPhysical && !stop.IsCancellationRequested)
        {
            try { physicalObserved = physicalUnavailable(); } catch (Exception error) { probeFailed = true; failures.Add(error); }
        }
        try { await closeTransport().ConfigureAwait(false); } catch (Exception error) { cleanupFailed = true; failures.Add(error); }
        try { await closeDevice().ConfigureAwait(false); } catch (Exception error) { cleanupFailed = true; failures.Add(error); }
        bool confirmed = onlyPhysical && (physicalObserved || causes.Any(error => error is PasswordReconnectPhysicalLossObservedException));
        if (!confirmed && onlyPhysical && !cleanupFailed && !probeFailed && !stop.IsCancellationRequested)
        {
            try { confirmed = physicalUnavailable(); } catch (Exception error) { probeFailed = true; failures.Add(error); }
        }
        if (confirmed && !cleanupFailed && !probeFailed && !stop.IsCancellationRequested) throw new PasswordReconnectPhysicalNetworkLostException();
        failures.ThrowIfAny();
    }
}

// Keeps only the caller's DPAPI ciphertext for the lifetime of one intent.
internal sealed class PasswordReconnectIntent : IDisposable
{
    private readonly object gate = new();
    private byte[]? protectedPassword;
    private readonly string username;

    internal PasswordReconnectIntent(DirectoryCredentialInput input)
    {
        username = input.Username;
        protectedPassword = input.ProtectedPassword.ToArray();
    }

    internal DirectoryCredential OpenAttempt(CancellationToken stop)
    {
        lock (gate)
        {
            stop.ThrowIfCancellationRequested();
            if (protectedPassword is null) throw new ObjectDisposedException(nameof(PasswordReconnectIntent));
            byte[] plain = ProtectedData.Unprotect(protectedPassword, null, DataProtectionScope.LocalMachine);
            try
            {
                stop.ThrowIfCancellationRequested();
                return new DirectoryCredential(Encoding.UTF8.GetBytes(username), plain);
            }
            catch { CryptographicOperations.ZeroMemory(plain); throw; }
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (protectedPassword is not null) CryptographicOperations.ZeroMemory(protectedPassword);
            protectedPassword = null;
        }
    }

    internal static bool RetentionAllowed(bool policyService, ActiveConnectionPolicy policy) =>
        policyService && policy.Reconnect && policy.MaximumRetries > 0;

    internal static void RequireExplicitRetryBinding(bool automaticAttempt, bool automaticBinding, Func<bool> assigned)
    {
        if (automaticAttempt && !automaticBinding && !assigned()) throw new PasswordReconnectExplicitBindingUnavailableException();
    }

    internal static bool OnlyObservedTransportLoss(Exception error)
    {
        IReadOnlyCollection<Exception> causes = error is AggregateException aggregate ? aggregate.Flatten().InnerExceptions : new[] { error };
        return causes.Count > 0 && causes.All(item => item is PasswordReconnectTransportClosedException or PasswordReconnectPhysicalLossObservedException);
    }

    internal static async ValueTask<byte[]?> ReadTransportAsync(IActiveTransport transport, CancellationToken stop)
    {
        try { return await transport.ReadAsync(stop) ?? throw new PasswordReconnectTransportClosedException(); }
        catch (EndOfStreamException error) { throw new PasswordReconnectTransportClosedException(error); }
        catch (IOException error) when (error.InnerException is SocketException socket && SocketFailure(socket))
        { throw new PasswordReconnectTransportClosedException(error); }
        catch (SocketException error) when (SocketFailure(error)) { throw new PasswordReconnectTransportClosedException(error); }
    }
    internal static async ValueTask WriteBatchAsync(IActiveTransport transport, IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop)
    {
        try { await transport.WriteBatchAsync(frames, stop); }
        catch (IOException error) when (error.InnerException is SocketException socket && SocketFailure(socket))
        { throw new PasswordReconnectTransportClosedException(error); }
        catch (SocketException error) when (SocketFailure(error)) { throw new PasswordReconnectTransportClosedException(error); }
    }

    // This wrapper is used only around the OS route/binding lookup, before
    // TLS, authentication, revocation and session resources are opened.
    internal static IPAddress ResolvePhysical(Func<IPAddress> resolve)
    {
        try { return resolve(); }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.NetworkDown or SocketError.NetworkUnreachable or
            SocketError.HostDown or SocketError.HostUnreachable)
        { throw new PasswordReconnectPhysicalRouteUnavailableException(error); }
    }

    internal static bool IsTransient(Exception error)
    {
        // Do not infer a network outage from an arbitrary IOException, EOF,
        // TLS/authentication error, cleanup failure or timeout.
        if (error is PasswordReconnectPhysicalNetworkLostException) return true;
        if (error is PasswordReconnectPhysicalRouteUnavailableException) return true;
        if (error is PasswordReconnectExplicitBindingUnavailableException) return true;
        if (error is ActiveConnectivityException { InnerException: OperationCanceledException }) return true;
        if (error is ActiveConnectivityException { InnerException: SocketException connect }) return SocketFailure(connect);
        return false;
    }

    internal static bool SocketFailure(SocketException error) => error.SocketErrorCode is
        SocketError.NetworkDown or SocketError.NetworkUnreachable or SocketError.NetworkReset or
        SocketError.ConnectionAborted or SocketError.ConnectionReset or SocketError.ConnectionRefused or
        SocketError.NotConnected or SocketError.HostDown or SocketError.HostUnreachable or SocketError.TimedOut or SocketError.Shutdown;
}
