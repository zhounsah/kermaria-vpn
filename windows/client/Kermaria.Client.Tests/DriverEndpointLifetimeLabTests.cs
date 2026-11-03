using System.Buffers.Binary;
using System.IO;
using Kermaria.Agent;

internal static class DriverEndpointLifetimeLabTests
{
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static async Task Failure<T>(Task task) where T : Exception
    {
        try { await task.WaitAsync(TimeSpan.FromSeconds(4)); }
        catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }
    private sealed class Io : IDriverControlIoLab
    {
        internal readonly ManualResetEventSlim ReleaseTx = new(), ReleaseRx = new();
        internal readonly TaskCompletionSource TxEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource RxEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool EmptyTx, FailRx;
        internal int TxCalls, RxCalls, RxAccepted, Closes;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(input.AsSpan(0, 4).SequenceEqual("KVK1"u8) &&
                BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(40)) == 5 &&
                input.AsSpan(8, 16).SequenceEqual(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray()) &&
                input.AsSpan(24, 16).SequenceEqual(OrganizationTagLab.ForId("org-a")), "IOCTL identity changed");
            if (code == DriverFrameEndpointLab.TxPullCode)
            {
                Interlocked.Increment(ref TxCalls); TxEntered.TrySetResult();
                if (EmptyTx) return 0;
                ReleaseTx.Wait();
                var frame = new byte[60]; frame[12] = 8; frame.CopyTo(output!, 0); return 60;
            }
            if (code == DriverFrameEndpointLab.RxPushCode)
            {
                Interlocked.Increment(ref RxCalls); RxEntered.TrySetResult(); ReleaseRx.Wait();
                if (FailRx) throw new IOException("RX IOCTL refused");
                Interlocked.Increment(ref RxAccepted); return 0;
            }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose()
        { ++Closes; ReleaseTx.Dispose(); ReleaseRx.Dispose(); }
    }
    private static DriverFrameEndpointLab Endpoint(Io io) => new(io,
        new(42, 5, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1]),
        "org-a", "hub-a", "session-a");
    private static Task Write(DriverFrameEndpointLab endpoint) => Task.Factory.StartNew(
        () => endpoint.WriteAsync(new byte[60], CancellationToken.None).AsTask(), CancellationToken.None,
        TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();

    internal static async Task RunAsync()
    {
        // Both real endpoint methods run concurrently against blocked IOCTL
        // doubles. Disposal must retain the borrowed handle until both return.
        using (var io = new Io())
        {
            var endpoint = Endpoint(io);
            var read = endpoint.ReadAsync(CancellationToken.None).AsTask(); var write = Write(endpoint);
            Task? closing = null;
            try
            {
                await Task.WhenAll(io.TxEntered.Task, io.RxEntered.Task).WaitAsync(TimeSpan.FromSeconds(3));
                Check(endpoint.DirectionResponsive(true) && endpoint.DirectionResponsive(false),
                    "fresh synchronous operations were reported lost");
                await Task.Delay(TimeSpan.FromMilliseconds(1100));
                Check(!endpoint.DirectionResponsive(true) && !endpoint.DirectionResponsive(false),
                    "blocked TX/RX IOCTLs still attest worker presence");
                await Failure<InvalidOperationException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
                await Failure<InvalidOperationException>(Write(endpoint));
                Check(io.TxCalls == 1 && io.RxCalls == 1, "same-direction overlap reached IOCTL");
                closing = endpoint.DisposeAsync().AsTask(); var second = endpoint.DisposeAsync().AsTask();
                Check(ReferenceEquals(closing, second) && !closing.IsCompleted && io.Closes == 0, "endpoint close acknowledged with IOCTL in flight");
                await Failure<ObjectDisposedException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
                await Failure<ObjectDisposedException>(Write(endpoint));
                io.ReleaseTx.Set(); await Failure<OperationCanceledException>(read);
                Check(!closing.IsCompleted && io.Closes == 0, "TX return released outstanding RX");
                io.ReleaseRx.Set(); await Failure<OperationCanceledException>(write);
                await closing.WaitAsync(TimeSpan.FromSeconds(3));
                Check(io.RxAccepted == 1, "test did not model an RX effect before late cancellation");
                Check(io.Closes == 0 && endpoint.DisposeAsync().AsTask().IsCompletedSuccessfully, "endpoint closed its session's handle");
            }
            finally
            {
                io.ReleaseTx.Set(); io.ReleaseRx.Set();
                try { await Task.WhenAll(read, write); } catch { }
                await (closing ?? endpoint.DisposeAsync().AsTask());
            }
        }
        using (var io = new Io { EmptyTx = true })
        {
            var endpoint = Endpoint(io); var read = endpoint.ReadAsync(CancellationToken.None).AsTask();
            await io.TxEntered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            var close = endpoint.DisposeAsync().AsTask();
            await Failure<OperationCanceledException>(read); await close.WaitAsync(TimeSpan.FromSeconds(3));
            Check(io.Closes == 0, "empty polling close touched borrowed handle");
        }
        using (var io = new Io { FailRx = true })
        {
            var endpoint = Endpoint(io); io.ReleaseRx.Set();
            await Failure<IOException>(Write(endpoint));
            await endpoint.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
            Check(io.Closes == 0, "failed IOCTL leaked operation or closed handle");
        }
        Console.WriteLine("OK: endpoint TX_PULL/RX_PUSH simultanés, présence révoquée si IOCTL bloqué, refus des doublons, drainage et handle emprunté conservé (doubles)");
    }
}
