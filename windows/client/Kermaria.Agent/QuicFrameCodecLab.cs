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

    private void EnsureOpen() { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(QuicFrameCodecLab)); }
    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0 && ownsStream) stream.Dispose();
    }
}
