using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

internal static class PasswordReconnectBridgeTests
{
    private sealed class FaultTransport(Exception failure) : IActiveTransport
    {
        public string Kind => "tls_tcp";
        public QuicAdmissionV3Lab Admission { get; } = QuicAdmissionV3Lab.FromV4([2, 0, 0, 0, 0, 1],
            Enumerable.Repeat((byte)1, 16).ToArray(), 7, 1, 1, (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 60, "org", "hub");
        public void CheckRevocation() { }
        public ValueTask<byte[]?> ReadAsync(CancellationToken stop) => ValueTask.FromException<byte[]?>(failure);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => ValueTask.FromException(failure);
        public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => ValueTask.FromException(failure);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
    private sealed class Endpoint(FrameBridgeBinding binding, Func<CancellationToken, ValueTask<byte[]?>> read) : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding => binding;
        public ValueTask<byte[]?> ReadAsync(CancellationToken cancellationToken) => read(cancellationToken);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }

    internal static async Task Run()
    {
        var binding = new FrameBridgeBinding("adapter", "org", "hub", "session", 1);
        var boundType = typeof(ActiveEthernetSession).GetNestedType("BoundTransport", System.Reflection.BindingFlags.NonPublic)!;
        ILabFrameEndpoint Bound(Exception error) => (ILabFrameEndpoint)Activator.CreateInstance(boundType,
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public, null,
            [new FaultTransport(error), binding], null)!;
        static async ValueTask<byte[]?> Wait(CancellationToken stop) { await Task.Delay(Timeout.Infinite, stop); return null; }
        async Task<Exception> Failure(Func<CancellationToken, ValueTask<byte[]?>> device,
            Func<CancellationToken, ValueTask<byte[]?>> transport)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await FrameBridgeLab.RunAsync(binding, new Endpoint(binding, device), new Endpoint(binding, transport), timeout.Token); }
            catch (Exception error) when (!timeout.IsCancellationRequested) { return error; }
            throw new InvalidOperationException("Bridge did not produce the expected failure");
        }
        var tapEof = await Failure(_ => ValueTask.FromResult<byte[]?>(null), Wait);
        var remoteEof = await Failure(Wait, _ => ValueTask.FromResult<byte[]?>(null));
        var denied = await Failure(Wait, _ => ValueTask.FromException<byte[]?>(new AuthenticationException("denied")));
        var codecEof = await Failure(Wait, _ => ValueTask.FromException<byte[]?>(new EndOfStreamException()));
        var boundEof = Bound(new EndOfStreamException());
        try { await boundEof.ReadAsync(CancellationToken.None); throw new InvalidOperationException("Expected transport EOF"); }
        catch (PasswordReconnectTransportClosedException) { }
        var boundDenial = Bound(new AuthenticationException("denied"));
        try { await boundDenial.ReadAsync(CancellationToken.None); throw new InvalidOperationException("Expected transport denial"); }
        catch (AuthenticationException) { }
        var boundIo = Bound(new IOException("unclassified"));
        try { await boundIo.ReadAsync(CancellationToken.None); throw new InvalidOperationException("Expected transport IO failure"); }
        catch (IOException error) when (error is not PasswordReconnectTransportClosedException) { }
        foreach (var error in new[] { tapEof, remoteEof, denied, codecEof })
            if (PasswordReconnectIntent.IsTransient(error))
                throw new InvalidOperationException("Unverified bridge closure or refusal was retried");
        if (tapEof.GetType() != remoteEof.GetType())
            throw new InvalidOperationException("Fixture no longer demonstrates the ambiguous endpoint closure");
        var firstFailure = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var simultaneousRefusal = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
        {
            var bridge = FrameBridgeLab.RunAsync(binding,
                new Endpoint(binding, _ => new ValueTask<byte[]?>(simultaneousRefusal.Task)),
                new Endpoint(binding, _ => new ValueTask<byte[]?>(firstFailure.Task)), deadline.Token,
                () => simultaneousRefusal.TrySetException(new AuthenticationException("concurrent refusal")), null);
            firstFailure.TrySetException(new IOException("first failure"));
            try { await bridge; throw new InvalidOperationException("Concurrent refusal was suppressed"); }
            catch (AggregateException error) when (error.Flatten().InnerExceptions.Any(e => e is IOException) &&
                error.Flatten().InnerExceptions.Any(e => e is AuthenticationException)) { }
            if (!simultaneousRefusal.Task.IsFaulted || deadline.IsCancellationRequested)
                throw new InvalidOperationException("Concurrent failure fixture did not reach drain");
        }
        Console.WriteLine("PASS bridge preserves simultaneous transport and authorization failures during drain");
        // This synthetic signal represents a physical binding loss confirmed by
        // the owner after teardown; the bridge itself does not emit it yet.
        var confirmed = new PasswordReconnectPhysicalNetworkLostException();
        if (!PasswordReconnectIntent.IsTransient(confirmed) ||
            PasswordReconnectIntent.IsTransient(new AggregateException(confirmed, new AuthenticationException())) ||
            PasswordReconnectIntent.IsTransient(new AggregateException(confirmed, new IOException("cleanup"))))
            throw new InvalidOperationException("Confirmed loss or concurrent failure classification is unsafe");
        async Task<Exception> CompletedLifetime(Exception failure, bool physicalLost, Exception? transportClose = null,
            Exception? deviceClose = null, CancellationToken stop = default)
        {
            try
            {
                await PasswordReconnectEthernetLifetime.RunAsync(() => Task.FromException(failure),
                    () => transportClose is null ? ValueTask.CompletedTask : ValueTask.FromException(transportClose),
                    () => deviceClose is null ? ValueTask.CompletedTask : ValueTask.FromException(deviceClose),
                    () => physicalLost, stop);
            }
            catch (Exception error) { return error; }
            throw new InvalidOperationException("Expected failed Ethernet lifetime");
        }
        var observedLoss = await CompletedLifetime(new PasswordReconnectPhysicalLossObservedException(), false);
        var remoteOnLostLink = await CompletedLifetime(new PasswordReconnectTransportClosedException(), true);
        var remoteOnLiveLink = await CompletedLifetime(new PasswordReconnectTransportClosedException(), false);
        var revokedDuringLoss = await CompletedLifetime(new AggregateException(new PasswordReconnectPhysicalLossObservedException(),
            new AuthenticationException("revoked")), true);
        var cleanupFailed = await CompletedLifetime(new PasswordReconnectPhysicalLossObservedException(), true,
            deviceClose: new IOException("device cleanup"));
        var bothLossSignals = await CompletedLifetime(new AggregateException(new PasswordReconnectPhysicalLossObservedException(),
            new PasswordReconnectTransportClosedException()), true);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        var cancelledLoss = await CompletedLifetime(new PasswordReconnectPhysicalLossObservedException(), true, stop: cancelled.Token);
        if (!PasswordReconnectIntent.IsTransient(observedLoss) || !PasswordReconnectIntent.IsTransient(remoteOnLostLink) ||
            !PasswordReconnectIntent.IsTransient(bothLossSignals) || PasswordReconnectIntent.IsTransient(remoteOnLiveLink) ||
            PasswordReconnectIntent.IsTransient(revokedDuringLoss) || PasswordReconnectIntent.IsTransient(cleanupFailed) ||
            PasswordReconnectIntent.IsTransient(cancelledLoss))
            throw new InvalidOperationException("Ethernet teardown incorrectly promoted loss, refusal or cleanup failure");
        Console.WriteLine("PASS Ethernet lifetime promotes only confirmed physical loss after successful cleanup");
        byte[] plain = Encoding.UTF8.GetBytes("fixture-password");
        byte[] cipher = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
        using var intent = new PasswordReconnectIntent(new DirectoryCredentialInput("fixture", cipher));
        CryptographicOperations.ZeroMemory(cipher);
        int attempts = 0;
        Exception? outcome = null;
        var controller = new L3ControllerLab(async (_, stop) =>
        {
            using var credential = intent.OpenAttempt(stop);
            if (!credential.Password.SequenceEqual(plain)) throw new InvalidOperationException("Attempt credential mismatch");
            attempts++;
            try
            {
                if (attempts == 1)
                {
                    await PasswordReconnectEthernetLifetime.RunAsync(async () =>
                    {
                        var bridgeFailure = await Failure(Wait, boundEof.ReadAsync);
                        System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(bridgeFailure).Throw();
                    }, () => ValueTask.CompletedTask, () => ValueTask.CompletedTask, () => true, stop);
                    throw new InvalidOperationException("Loss was not propagated");
                }
                throw new AuthenticationException("fixture denied on fresh admission");
            }
            catch (Exception error) { outcome = error; throw; }
        }, _ => { });
        async Task AwaitFault()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (controller.Status != L3ControlState.Faulted) await Task.Delay(10, deadline.Token);
        }
        controller.Execute("Connect", true); await AwaitFault();
        if (outcome is null || !PasswordReconnectIntent.IsTransient(outcome)) throw new InvalidOperationException("Confirmed loss not retryable");
        controller.Execute("Connect", true); await AwaitFault();
        if (attempts != 2 || outcome is null || PasswordReconnectIntent.IsTransient(outcome))
            throw new InvalidOperationException("Fresh admission denial should terminate retries");
        await controller.StopAsync();
        CryptographicOperations.ZeroMemory(plain);
        Console.WriteLine("PASS bridge endpoint EOF and refusal stay terminal; confirmed physical loss alone is retryable");
    }
}
