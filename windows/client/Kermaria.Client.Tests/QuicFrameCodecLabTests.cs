using System.IO;
using Kermaria.Agent;

internal static class QuicFrameCodecLabTests
{
    private sealed class Duplex(byte[] input, bool block = false) : Stream
    {
        private int position;
        internal readonly MemoryStream Written = new();
        internal bool Closed;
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
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            if (Closed) throw new ObjectDisposedException(nameof(Duplex));
            Written.Write(buffer.Span);
            return ValueTask.CompletedTask;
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


