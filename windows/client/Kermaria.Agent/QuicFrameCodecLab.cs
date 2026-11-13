using System.Buffers.Binary;
using System.IO;

namespace Kermaria.Agent;

// LAB_ONLY framing only. This type does not establish or authenticate a session.
// The caller must own an already authenticated, admitted duplex stream and close
// the underlying QUIC connection whenever this codec closes it.
internal sealed class QuicFrameCodecLab : IDisposable
{
    internal const int MinimumFrame = 14;
    internal const int MaximumFrame = 1522;
    internal const int MaximumBatchFrames = 32;
    internal const int MaximumBatchBytes = 64 * 1024;
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private readonly Stream stream;
    private readonly bool ownsStream;
    private readonly SemaphoreSlim readLock = new(1, 1), writeLock = new(1, 1);
    private int closed;

    internal QuicFrameCodecLab(Stream stream, bool ownsStream = true)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead || !stream.CanWrite) throw new ArgumentException("Duplex stream required", nameof(stream));
        this.stream = stream;
        this.ownsStream = ownsStream;
    }

    internal async ValueTask<byte[]> ReadAsync(CancellationToken token)
    {
        await readLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            try
            {
                var header = new byte[2];
                await stream.ReadExactlyAsync(header.AsMemory(0, 1), token).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(Deadline);
                await stream.ReadExactlyAsync(header.AsMemory(1, 1), timeout.Token).ConfigureAwait(false);
                int length = BinaryPrimitives.ReadUInt16BigEndian(header);
                if (length is < MinimumFrame or > MaximumFrame) throw new InvalidDataException("Invalid LAB_ONLY frame length");
                var frame = new byte[length];
                await stream.ReadExactlyAsync(frame, timeout.Token).ConfigureAwait(false);
                return frame;
            }
            catch { Dispose(); throw; }
        }
        finally { readLock.Release(); }
    }

    internal async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        await writeLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            if (frame.Length is < MinimumFrame or > MaximumFrame) throw new ArgumentOutOfRangeException(nameof(frame));
            try
            {
                var packet = new byte[frame.Length + 2];
                BinaryPrimitives.WriteUInt16BigEndian(packet, (ushort)frame.Length);
                frame.CopyTo(packet.AsMemory(2));
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(Deadline);
                await stream.WriteAsync(packet, timeout.Token).ConfigureAwait(false);
            }
            catch { Dispose(); throw; }
        }
        finally { writeLock.Release(); }
    }

    internal async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(frames);
        if (frames.Count == 1)
        {
            await WriteAsync(frames[0], token).ConfigureAwait(false);
            return;
        }
        await writeLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            int count = frames.Count;
            if (count is < 1 or > MaximumBatchFrames) throw new ArgumentOutOfRangeException(nameof(frames));
            // Capture les références une fois : une liste mutable ne peut pas modifier les tailles après validation.
            var snapshot = new ReadOnlyMemory<byte>[count];
            int size = 0;
            for (int i = 0; i < count; i++)
            {
                ReadOnlyMemory<byte> frame = frames[i];
                if (frame.Length is < MinimumFrame or > MaximumFrame) throw new ArgumentOutOfRangeException(nameof(frames));
                size += frame.Length + 2;
                if (size > MaximumBatchBytes) throw new ArgumentOutOfRangeException(nameof(frames));
                snapshot[i] = frame;
            }
            try
            {
                var packet = new byte[size];
                int offset = 0;
                foreach (ReadOnlyMemory<byte> frame in snapshot)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), (ushort)frame.Length);
                    frame.CopyTo(packet.AsMemory(offset + 2));
                    offset += frame.Length + 2;
                }
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(Deadline);
                await stream.WriteAsync(packet, timeout.Token).ConfigureAwait(false);
            }
            catch { Dispose(); throw; }
        }
        finally { writeLock.Release(); }
    }

    private void EnsureOpen() { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(QuicFrameCodecLab)); }
    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0 && ownsStream) stream.Dispose();
    }
}
