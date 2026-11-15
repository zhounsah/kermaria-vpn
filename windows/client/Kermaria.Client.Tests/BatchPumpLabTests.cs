using System.Buffers;
using System.ComponentModel;
using System.IO;
using System.Security.Authentication;
using Kermaria.Agent;

internal static class BatchPumpLabTests
{
    private static readonly byte[] Mac = [2, 0, 0, 0, 0, 1];
    private static readonly FrameBridgeBinding Binding = new("instance", "org", "hub", "session", 1);
    private sealed class Endpoint : ILabBatchFrameEndpoint
    {
        public FrameBridgeBinding Binding => BatchPumpLabTests.Binding;
        internal LabFrameBatch? Next;
        internal int Writes, Frames;
        internal bool Deny, HoldWrite;
        internal readonly TaskCompletionSource Writing = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ValueTask<byte[]?> ReadAsync(CancellationToken token) => throw new Exception("Single read used by batch pump");
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => throw new Exception("Single write used by batch pump");
        public async ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token)
        {
            if (Next is { } batch) { Next = null; return batch; }
            await Task.Delay(Timeout.Infinite, token); throw new Exception("unreachable");
        }
        public async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token)
        {
            token.ThrowIfCancellationRequested(); Writing.TrySetResult();
            if (Deny) throw new IOException("security", new Win32Exception(5));
            if (HoldWrite) await Release.Task;
            Check(frames.All(f => f.Length == 60), "Storage returned during awaited write");
            Writes++; Frames += frames.Count;
        }
    }
    private static LabFrameBatch Batch(bool outgoing, bool invalidSecond = false)
    {
        var storage = ArrayPool<byte>.Shared.Rent(180); storage.AsSpan(0, 180).Clear();
        var frames = new ReadOnlyMemory<byte>[3];
        for (int i = 0; i < 3; ++i)
        {
            var f = storage.AsSpan(i * 60, 60); Mac.CopyTo(f.Slice(outgoing ? 6 : 0));
            f[outgoing ? 0 : 6] = 2; f[outgoing ? 5 : 11] = 2; f[12] = 8;
            frames[i] = storage.AsMemory(i * 60, 60);
        }
        if (invalidSecond) storage[60 + (outgoing ? 6 : 0)] = 4;
        return new(storage, frames);
    }
    internal static async Task RunAsync()
    {
        foreach (bool outgoing in new[] { false, true })
        {
            var batch = Batch(outgoing); var source = new Endpoint { Next = batch }; var sink = new Endpoint { HoldWrite = true };
            using var cancel = new CancellationTokenSource();
            var pump = SessionOrchestratorLab.PumpReadinessDirectionAsync(Binding, source, sink, Mac, outgoing,
                cancel.Token, () => SessionLeaseProtocolLab.MaximumTtl);
            await sink.Writing.Task.WaitAsync(TimeSpan.FromSeconds(3));
            cancel.Cancel(); Check(!pump.IsCompleted && batch.Frames[0].Length == 60, "Cancellation returned in-use batch");
            sink.Release.TrySetResult(); await Reject<OperationCanceledException>(pump);
            Check(sink.Writes == 1 && sink.Frames == 3 && batch.Frames.All(f => f.IsEmpty), "Batch not written/drained/disposed");
        }
        {
            var source = new Endpoint { Next = Batch(true, invalidSecond: true) }; var sink = new Endpoint();
            await Reject<InvalidDataException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(Binding, source, sink, Mac, true,
                CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl));
            Check(sink.Writes == 0 && !sink.Writing.Task.IsCompleted, "Invalid second frame caused partial write");
        }
        {
            var source = new Endpoint { Next = Batch(false) }; var sink = new Endpoint { Deny = true }; var events = new List<string>();
            await Reject<IOException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(Binding, source, sink, Mac, false,
                CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl, events.Add));
            Check(sink.Writes == 0 && events.Contains("rx_write_error") && !events.Contains("rx_push_refused"), "Security denial retried");
        }
        {
            int checks = 0; var source = new Endpoint { Next = Batch(true) }; var sink = new Endpoint();
            await Reject<AuthenticationException>(SessionOrchestratorLab.PumpReadinessDirectionAsync(Binding, source, sink, Mac, true,
                CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl, verifyReadiness: _ =>
                { if (++checks == 3) throw new AuthenticationException("revoked"); return ValueTask.CompletedTask; }));
            Check(sink.Writes == 0, "Batch crossed admission revocation");
        }
        Console.WriteLine("PASS pompes batch : TX/RX, validation du lot entier, révocation, refus de sécurité, annulation et mémoire possédée (doubles).");
    }
    private static void Check(bool value, string text) { if (!value) throw new Exception(text); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
}
