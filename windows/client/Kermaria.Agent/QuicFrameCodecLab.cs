using System.Buffers;
using System.Buffers.Binary;
using System.IO;

namespace Kermaria.Agent;

// LAB_ONLY framing over an already authenticated stream. Failure closes the codec;
// the lifetime owner is responsible for closing the underlying connection.
internal sealed class QuicFrameCodecLab : IDisposable
{
    internal const int MinimumFrame = 14;
    internal const int MaximumFrame = 1522;
    internal const int MaximumBatchFrames = 64;
    internal const int MaximumBatchBytes = MaximumBatchFrames * (MaximumFrame + 2);
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private readonly Stream stream;
    private readonly bool ownsStream;
    private readonly SemaphoreSlim readLock = new(1, 1), writeLock = new(1, 1);
    // Only accessed under readLock. Retains complete and partial frames across calls.
    private readonly byte[] pending = new byte[MaximumBatchBytes];
    private int pendingCount;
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
        using var batch = await ReadBatchAsync(1, token).ConfigureAwait(false);
        return batch.Frames[0].ToArray();
    }

    internal async ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token)
    {
        if (maximumFrames is < 1 or > MaximumBatchFrames) throw new ArgumentOutOfRangeException(nameof(maximumFrames));
        await readLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                bool deadlineStarted = false;
                while (true)
                {
                    int offset = 0, count = 0;
                    while (count < maximumFrames && pendingCount - offset >= 2)
                    {
                        int length = BinaryPrimitives.ReadUInt16BigEndian(pending.AsSpan(offset, 2));
                        if (length is < MinimumFrame or > MaximumFrame) throw new InvalidDataException("Invalid LAB_ONLY frame length");
                        if (pendingCount - offset < length + 2) break;
                        offset += length + 2;
                        count++;
                    }
                    if (count != 0)
                    {
                        byte[] storage = ArrayPool<byte>.Shared.Rent(offset);
                        try
                        {
                            pending.AsSpan(0, offset).CopyTo(storage);
                            var frames = new ReadOnlyMemory<byte>[count];
                            int position = 0;
                            for (int i = 0; i < count; i++)
                            {
                                int length = BinaryPrimitives.ReadUInt16BigEndian(storage.AsSpan(position, 2));
                                frames[i] = storage.AsMemory(position + 2, length);
                                position += length + 2;
                            }
                            pending.AsSpan(offset, pendingCount - offset).CopyTo(pending);
                            pendingCount -= offset;
                            return new LabFrameBatch(storage, frames);
                        }
                        catch { ArrayPool<byte>.Shared.Return(storage, clearArray: true); throw; }
                    }
                    if (pendingCount > 0 && !deadlineStarted)
                    {
                        timeout.CancelAfter(Deadline);
                        deadlineStarted = true;
                    }
                    int read = await stream.ReadAsync(pending.AsMemory(pendingCount), timeout.Token).ConfigureAwait(false);
                    if (read == 0) throw new EndOfStreamException("LAB_ONLY frame stream ended");
                    pendingCount += read;
                }
            }
            catch { Dispose(); throw; }
        }
        finally { readLock.Release(); }
    }

    internal ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => WriteBatchAsync([frame], token);

    internal async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(frames);
        await writeLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            EnsureOpen();
            int count = frames.Count;
            if (count is < 1 or > MaximumBatchFrames) throw new ArgumentOutOfRangeException(nameof(frames));
            var snapshot = new ReadOnlyMemory<byte>[count];
            int size = 0;
            for (int i = 0; i < count; i++)
            {
                var frame = frames[i];
                if (frame.Length is < MinimumFrame or > MaximumFrame) throw new ArgumentOutOfRangeException(nameof(frames));
                size += frame.Length + 2;
                snapshot[i] = frame;
            }
            byte[] packet = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                int offset = 0;
                foreach (var frame in snapshot)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), (ushort)frame.Length);
                    frame.CopyTo(packet.AsMemory(offset + 2));
                    offset += frame.Length + 2;
                }
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(Deadline);
                await stream.WriteAsync(packet.AsMemory(0, size), timeout.Token).ConfigureAwait(false);
            }
            catch { Dispose(); throw; }
            finally { ArrayPool<byte>.Shared.Return(packet, clearArray: true); }
        }
        finally { writeLock.Release(); }
    }

    private void EnsureOpen() { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(QuicFrameCodecLab)); }
    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0 && ownsStream) stream.Dispose();
    }
}
