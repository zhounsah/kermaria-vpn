using System.Buffers.Binary;
using System.IO;
using System.Net;
using Kermaria.Agent;

internal static class TransportLifetimeLabTests
{
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static async Task<T> Failure<T>(Task task) where T : Exception
    {
        try { await task.WaitAsync(TimeSpan.FromSeconds(4)); }
        catch (T error) { return error; }
        throw new Exception("Expected " + typeof(T).Name);
    }
    private sealed class Duplex : Stream
    {
        internal readonly TaskCompletionSource ReadStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource WriteStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource ReleaseRead = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool IgnoreReadCancellation;
        internal bool ReturnFrameAfterCancellation;
        private int position;
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            ReadStarted.TrySetResult();
            if (IgnoreReadCancellation) await ReleaseRead.Task;
            else await ReleaseRead.Task.WaitAsync(token);
            if (ReturnFrameAfterCancellation)
            {
                byte[] encoded = [0, 14, ..new byte[14]];
                int length = Math.Min(buffer.Length, encoded.Length - position);
                encoded.AsMemory(position, length).CopyTo(buffer); position += length; return length;
            }
            throw new IOException("Perte distante simulée");
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        { WriteStarted.TrySetResult(); await Task.Delay(Timeout.Infinite, token); }
        public override void Flush() { }
        public override int Read(byte[] b, int o, int n) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long n) => throw new NotSupportedException();
    }
    private sealed class Resource : IDisposable
    {
        internal readonly TaskCompletionSource Released = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Dispose() => Released.TrySetResult();
    }
    private sealed class Control : ISessionControlLab
    {
        private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        internal int Revokes;
        internal bool Closed;
        public void VerifyCapabilities() { }
        public DriverIdentityLab QueryIdentity(ulong luid) => new(luid, 5, Id, [2, 0, 0, 0, 0, 1]);
        public DriverIdentityLab BindIdentity(ulong luid) => QueryIdentity(luid);
        public void ActivateLease(SessionLeaseProtocolLab lease, ulong ttl)
        {
            _ = lease.BeginActivate(ttl);
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), 500); lease.AcceptResponse(response);
        }
        public void RenewLease(SessionLeaseProtocolLab lease, ulong ttl) => throw new Exception("unexpected renewal");
        public void RevokeLease(SessionLeaseProtocolLab lease) { _ = lease.Revoke(); ++Revokes; }
        public void Dispose() => Closed = true;
    }
    internal static async Task RunAsync()
    {
        // A read failure must reach KVX1's caller without awaiting native close,
        // and must cancel the opposite direction rather than leave a writer alive.
        {
            using var stream = new Duplex();
            int connectionCloses = 0, streamCloses = 0;
            await using var lifetime = new QuicFrameLifetimeLab(stream,
                () => { ++connectionCloses; return ValueTask.CompletedTask; },
                () => { ++streamCloses; return ValueTask.CompletedTask; });
            var write = lifetime.WriteAsync(new byte[60], CancellationToken.None).AsTask();
            var read = lifetime.ReadAsync(CancellationToken.None).AsTask();
            await Task.WhenAll(stream.ReadStarted.Task, stream.WriteStarted.Task).WaitAsync(TimeSpan.FromSeconds(3));
            stream.ReleaseRead.SetResult();
            await Failure<IOException>(read); await Failure<OperationCanceledException>(write);
            Check(connectionCloses == 0 && streamCloses == 0, "frame failure awaited or started native close before revocation");
            await Failure<ObjectDisposedException>(lifetime.ReadAsync(CancellationToken.None).AsTask());
            await lifetime.DisposeAsync();
            Check(connectionCloses == 1 && streamCloses == 1, "native resources not closed exactly once");
        }
        // Even a non-cooperative read continuation must finish before disposal
        // is acknowledged; native close is attempted to interrupt the read.
        {
            using var stream = new Duplex { IgnoreReadCancellation = true, ReturnFrameAfterCancellation = true };
            int streamCloses = 0;
            var lifetime = new QuicFrameLifetimeLab(stream, () => ValueTask.CompletedTask,
                () => { ++streamCloses; return ValueTask.CompletedTask; });
            var read = lifetime.ReadAsync(CancellationToken.None).AsTask();
            await stream.ReadStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));
            var first = lifetime.DisposeAsync().AsTask(); var second = lifetime.DisposeAsync().AsTask();
            Check(ReferenceEquals(first, second) && !first.IsCompleted && streamCloses == 1, "close acknowledged before frame continuation drained");
            stream.ReleaseRead.SetResult(); await Failure<OperationCanceledException>(read);
            await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(3));
        }
        // Regression of the actual session/resource boundary: another caller
        // starts native close first. Final KVX1 must not make a second Dispose
        // look completed while that first close is still blocked.
        foreach (bool closeFails in new[] { false, true })
        {
            using var stream = new Duplex();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int connectionCloses = 0, streamCloses = 0;
            async ValueTask CloseConnection()
            {
                ++connectionCloses; entered.TrySetResult(); await release.Task;
                if (closeFails) throw new IOException("Fermeture native ambiguë");
            }
            ValueTask CloseStream()
            {
                ++streamCloses;
                if (closeFails) throw new IOException("Fermeture flux ambiguë");
                return ValueTask.CompletedTask;
            }
            var lifetime = new QuicFrameLifetimeLab(stream, CloseConnection, CloseStream);
            var externalClose = lifetime.DisposeAsync().AsTask();
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            var guard = new SessionOwnershipGuardLab(); var resource = new Resource(); var control = new Control();
            var id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
            var profile = new AuthorizedSessionProfileLab(42, id, [2, 0, 0, 0, 0, 1], "org-a", "hub-a", 1, 10);
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, 4433),
                "lab.invalid", null!, null!, new("pending", "org-a", "hub-a", "pending", 1));
            var reports = new List<string>();
            ReadinessDrainPendingException? pending = null;
            try
            {
                var session = LabServiceSession.WithRetainedResourceAsync(resource,
                    () => SessionOrchestratorLab.RunCoreAsync(profile, options, () => control,
                        (_, _) => Task.FromResult<IAsyncDisposable>(lifetime), CancellationToken.None,
                        ownership: guard, report: reports.Add), reports.Add);
                pending = await Failure<ReadinessDrainPendingException>(session);
                Check(control.Revokes == 1 && control.Closed && !resource.Released.Task.IsCompleted && !externalClose.IsCompleted,
                    "KVX1 released credentials before native transport close");
                bool refused = false;
                try { guard.Enter(); } catch (InvalidOperationException) { refused = true; }
                Check(refused, "parallel reconnect allowed during native close");
            }
            finally { release.TrySetResult(); }
            if (closeFails)
            {
                var failure = await Failure<AggregateException>(pending!.Completion);
                var sharedFailure = await Failure<AggregateException>(externalClose);
                Check(ReferenceEquals(failure, sharedFailure) && failure.InnerExceptions.Count == 2,
                    "disposal callers did not share both native failures");
                bool refused = false;
                try { guard.Enter(); } catch (InvalidOperationException) { refused = true; }
                Check(refused && reports.Contains("session_quarantined reason=cleanup_failed"), "ambiguous native close did not quarantine");
            }
            else
            {
                await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3)); await externalClose;
                guard.Enter(); guard.Exit(false);
            }
            await resource.Released.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Check(connectionCloses == 1 && streamCloses == 1, "duplicate or skipped native close");
        }
        Console.WriteLine("OK: cycle de vie transport, perte immédiate et arrêt pair, Dispose partagé, drainage actif, KVX1 et rétention, quarantaine sur fermeture ambiguë (doubles, sans SCM/pilote)");
    }
}
