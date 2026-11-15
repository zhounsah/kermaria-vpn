using System.IO;
using Kermaria.Agent;

internal static class QuicFrameCodecLabTests
{
    private sealed class Duplex(byte[] input, bool block = false, bool blockWrites = false) : Stream
    {
        private int position;
        internal readonly MemoryStream Written = new();
        internal bool Closed;
        internal int WriteCalls;
        internal readonly TaskCompletionSource WriteStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override bool CanRead => !Closed;
        public override bool CanSeek => false;
        public override bool CanWrite => !Closed;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (block) await Task.Delay(Timeout.Infinite, token);
            if (Closed) throw new ObjectDisposedException(nameof(Duplex));
            if (position == input.Length) return 0;
            buffer.Span[0] = input[position++]; // force fragmentation even when more data exists
            return 1;
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            Interlocked.Increment(ref WriteCalls);
            WriteStarted.TrySetResult();
            if (blockWrites) await Task.Delay(Timeout.Infinite, token);
            token.ThrowIfCancellationRequested();
            if (Closed) throw new ObjectDisposedException(nameof(Duplex));
            Written.Write(buffer.Span);
        }
        protected override void Dispose(bool disposing) { Closed = true; base.Dispose(disposing); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    internal static async Task RunAsync()
    {
        foreach (var length in new[] { 14, 60, 1518, 1522 })
        {
            var frame = Enumerable.Repeat((byte)0x5a, length).ToArray();
            var encoded = new byte[length + 2]; encoded[0] = (byte)(length >> 8); encoded[1] = (byte)length; frame.CopyTo(encoded, 2);
            var io = new Duplex(encoded);
            using var codec = new QuicFrameCodecLab(io);
            Check((await codec.ReadAsync(CancellationToken.None)).SequenceEqual(frame), "fragmented read");
            await codec.WriteAsync(frame, CancellationToken.None);
            Check(io.Written.ToArray().SequenceEqual(encoded), "wire vector");
        }
        foreach (var encoded in new[] { Array.Empty<byte>(), new byte[] { 0 }, new byte[] { 0, 13 }, new byte[] { 5, 247 }, new byte[] { 0, 14, 1 } })
        {
            var io = new Duplex(encoded); using var codec = new QuicFrameCodecLab(io);
            if (encoded.Length == 2) await ExpectFailure<InvalidDataException>(codec.ReadAsync(CancellationToken.None).AsTask());
            else await ExpectFailure<EndOfStreamException>(codec.ReadAsync(CancellationToken.None).AsTask());
            Check(io.Closed, "invalid input did not close stream");
            await ExpectFailure<ObjectDisposedException>(codec.WriteAsync(new byte[60], CancellationToken.None).AsTask());
        }
        var blocked = new Duplex(Array.Empty<byte>(), block: true);
        using (var codec = new QuicFrameCodecLab(blocked))
        using (var cancel = new CancellationTokenSource())
        {
            var pending = codec.ReadAsync(cancel.Token).AsTask();
            cancel.Cancel();
            await ExpectFailure<OperationCanceledException>(pending);
            Check(blocked.Closed, "cancelled read did not close stream");
        }
        var output = new Duplex(Array.Empty<byte>());
        using (var codec = new QuicFrameCodecLab(output))
        {
            await ExpectFailure<ArgumentOutOfRangeException>(codec.WriteAsync(new byte[13], CancellationToken.None).AsTask());
            Check(output.Written.Length == 0 && !output.Closed, "invalid local frame affected stream");
        }
        for (int count = 1; count <= 64; count++)
        {
            var frames = Enumerable.Range(0, count).Select(i => (ReadOnlyMemory<byte>)Enumerable.Repeat((byte)i, i % 2 == 0 ? 14 : 1522).ToArray()).ToArray();
            var io = new Duplex([]);
            using var codec = new QuicFrameCodecLab(io);
            await codec.WriteBatchAsync(frames, CancellationToken.None);
            Check(io.WriteCalls == 1 && io.Written.Length <= QuicFrameCodecLab.MaximumBatchBytes, "batch write count or size");
            var reader = new Duplex(io.Written.ToArray());
            using var decoder = new QuicFrameCodecLab(reader);
            foreach (var expected in frames)
                Check((await decoder.ReadAsync(CancellationToken.None)).AsSpan().SequenceEqual(expected.Span), "batch wire decode");
        }
        var batchIo = new Duplex([]);
        using (var codec = new QuicFrameCodecLab(batchIo))
        {
            await ExpectFailure<ArgumentOutOfRangeException>(codec.WriteBatchAsync([], CancellationToken.None).AsTask());
            await ExpectFailure<ArgumentOutOfRangeException>(codec.WriteBatchAsync(Enumerable.Repeat<ReadOnlyMemory<byte>>(new byte[14], 65).ToArray(), CancellationToken.None).AsTask());
            await ExpectFailure<ArgumentOutOfRangeException>(codec.WriteBatchAsync([new byte[14], new byte[13]], CancellationToken.None).AsTask());
            await ExpectFailure<ArgumentOutOfRangeException>(codec.WriteBatchAsync([new byte[14], new byte[1523]], CancellationToken.None).AsTask());
            Check(batchIo.WriteCalls == 0 && !batchIo.Closed, "invalid batch wrote partial data or closed codec");
        }
        var blockedWrite = new Duplex([], blockWrites: true);
        int connectionCloses = 0, streamCloses = 0;
        var lifetime = new QuicFrameLifetimeLab(blockedWrite,
            () => { connectionCloses++; return ValueTask.CompletedTask; },
            () => { streamCloses++; return ValueTask.CompletedTask; });
        using (var cancel = new CancellationTokenSource())
        {
            var writing = lifetime.WriteBatchAsync([new byte[60], new byte[60]], cancel.Token).AsTask();
            await blockedWrite.WriteStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cancel.Cancel();
            await ExpectFailure<OperationCanceledException>(writing);
            await ExpectFailure<ObjectDisposedException>(lifetime.WriteBatchAsync([new byte[60]], CancellationToken.None).AsTask());
            await lifetime.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Check(connectionCloses == 1 && streamCloses == 1 && blockedWrite.WriteCalls == 1, "batch cancellation did not seal and drain");
        }
        var ownedByTransport = new Duplex([]);
        var borrowedCodec = new QuicFrameCodecLab(ownedByTransport, ownsStream: false);
        borrowedCodec.Dispose();
        Check(!ownedByTransport.Closed, "borrowed stream disposed before QUIC connection");
        await ExpectFailure<ObjectDisposedException>(borrowedCodec.WriteAsync(new byte[60], CancellationToken.None).AsTask());
        Console.WriteLine("OK: LAB_ONLY QUIC frame codec vectors, partial reads, bounds, truncation and cancellation (mock stream)");
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task ExpectFailure<T>(Task task) where T : Exception
    {
        try { await task; } catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }
}


