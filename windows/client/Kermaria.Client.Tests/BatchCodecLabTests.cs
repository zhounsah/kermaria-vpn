using System.IO;
using Kermaria.Agent;

internal static class BatchCodecLabTests
{
    private sealed class ChunkStream(byte[] input, int chunk = int.MaxValue, bool retainWrites = true) : Stream
    {
        private int position;
        internal int Writes, Reads;
        internal readonly MemoryStream Output = new();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            Reads++;
            int n = Math.Min(Math.Min(chunk, buffer.Length), input.Length - position);
            input.AsMemory(position, n).CopyTo(buffer); position += n;
            return ValueTask.FromResult(n);
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested(); Writes++; if (retainWrites) Output.Write(buffer.Span); return ValueTask.CompletedTask;
        }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
    private sealed class FragmentWaitStream : Stream
    {
        private bool delivered;
        public override bool CanRead => true; public override bool CanWrite => true; public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (!delivered) { delivered = true; buffer.Span[0] = 0; return 1; }
            await Task.Delay(Timeout.Infinite, token); return 0;
        }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
    private sealed class DelayedWriteStream : Stream
    {
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal byte[]? Result;
        public override bool CanRead => true; public override bool CanWrite => true; public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            Started.TrySetResult(); await Release.Task; Result = buffer.ToArray();
        }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
    internal static async Task RunAsync()
    {
        var frames = Enumerable.Range(0, 64).Select(i => (ReadOnlyMemory<byte>)Enumerable.Repeat((byte)i, 1522).ToArray()).ToArray();
        var output = new ChunkStream([]);
        using (var writer = new QuicFrameCodecLab(output)) await writer.WriteBatchAsync(frames, CancellationToken.None);
        Check(output.Writes == 1 && output.Output.Length == 64 * 1524, "single bounded stream write");
        var source = new ChunkStream(output.Output.ToArray());
        using (var reader = new QuicFrameCodecLab(source))
        {
            using var first = await reader.ReadBatchAsync(10, CancellationToken.None);
            Check(first.Count == 10 && first.Frames[9].Span.SequenceEqual(frames[9].Span), "batch and ownership");
            Check((await reader.ReadAsync(CancellationToken.None)).AsSpan().SequenceEqual(frames[10].Span), "mixed legacy");
            using var rest = await reader.ReadBatchAsync(64, CancellationToken.None);
            Check(rest.Count == 53 && rest.Frames[52].Span.SequenceEqual(frames[63].Span), "leftover drain");
            Check(source.Reads == 1 && first.Frames[0].Span.SequenceEqual(frames[0].Span), "read count and lease");
        }
        var partial = new ChunkStream(output.Output.ToArray(), 17);
        using (var reader = new QuicFrameCodecLab(partial))
        {
            using var batch = await reader.ReadBatchAsync(64, CancellationToken.None);
            Check(batch.Count >= 1 && batch.Frames[0].Span.SequenceEqual(frames[0].Span), "fragmented frame");
        }
        foreach (var bytes in new[] { new byte[] { 0 }, new byte[] { 0, 14, 1 }, new byte[] { 0, 13 }, new byte[] { 5, 247 } })
        {
            using var reader = new QuicFrameCodecLab(new ChunkStream(bytes));
            try { using var ignored = await reader.ReadBatchAsync(64, CancellationToken.None); throw new Exception("invalid input accepted"); }
            catch (Exception e) when (e is EndOfStreamException or InvalidDataException) { }
        }
        using (var reader = new QuicFrameCodecLab(new ChunkStream([])))
        {
            foreach (int limit in new[] { 0, 65 })
            {
                try { using var ignored = await reader.ReadBatchAsync(limit, CancellationToken.None); throw new Exception("invalid limit accepted"); }
                catch (ArgumentOutOfRangeException) { }
            }
        }
        using (var reader = new QuicFrameCodecLab(new FragmentWaitStream()))
        using (var cancel = new CancellationTokenSource())
        {
            var read = reader.ReadBatchAsync(64, cancel.Token).AsTask();
            cancel.Cancel();
            try { using var ignored = await read; throw new Exception("cancellation ignored"); }
            catch (OperationCanceledException) { }
        }
        using (var reader = new QuicFrameCodecLab(new FragmentWaitStream()))
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            try { using var ignored = await reader.ReadBatchAsync(64, CancellationToken.None); throw new Exception("fragment deadline ignored"); }
            catch (OperationCanceledException) { }
            Check(clock.Elapsed >= TimeSpan.FromSeconds(4) && clock.Elapsed < TimeSpan.FromSeconds(10), "fragment deadline");
        }
        var delayed = new DelayedWriteStream();
        var lifetime = new QuicFrameLifetimeLab(delayed, () => ValueTask.CompletedTask, () => ValueTask.CompletedTask);
        using (var cancel = new CancellationTokenSource())
        {
            var writing = lifetime.WriteBatchAsync(frames, cancel.Token).AsTask();
            await delayed.Started.Task; cancel.Cancel();
            var closing = lifetime.DisposeAsync().AsTask();
            Check(!closing.IsCompleted && !writing.IsCompleted, "drain returned during pending write");
            delayed.Release.TrySetResult();
            try { await writing; throw new Exception("late cancel ignored"); } catch (OperationCanceledException) { }
            await closing;
            Check(delayed.Result is { Length: 97536 } && delayed.Result[2] == 0 && delayed.Result[1526] == 1, "pooled packet lifetime");
        }
        // Warm pool, then report managed allocation for a stable synchronous mock path.
        var sink = new ChunkStream([], retainWrites: false);
        using (var writer = new QuicFrameCodecLab(sink))
        {
            await writer.WriteBatchAsync(frames, CancellationToken.None);
            long start = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 10; i++) await writer.WriteBatchAsync(frames, CancellationToken.None);
            Console.WriteLine($"Batch codec: {GC.GetAllocatedBytesForCurrentThread() - start} octets alloués pour 10 écritures simulées, {sink.Writes} écritures");
        }
        Console.WriteLine("OK: batch codec chunks, leases, mix, bounds, truncation, cancellation and drain");
    }
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
}
