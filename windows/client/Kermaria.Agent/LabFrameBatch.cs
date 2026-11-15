using System.Buffers;

namespace Kermaria.Agent;

// Owned, bounded memory. A batch cannot outlive its awaited destination write.
internal sealed class LabFrameBatch : IDisposable
{
    internal const int MaximumFrames = 64;
    private byte[]? storage;
    private readonly bool pooled;
    internal ReadOnlyMemory<byte>[] Frames { get; }
    internal int Count => Frames.Length;

    internal LabFrameBatch(byte[] storage, ReadOnlyMemory<byte>[] frames, bool pooled = true)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(frames);
        if (frames.Length is < 1 or > MaximumFrames) throw new ArgumentOutOfRangeException(nameof(frames));
        this.storage = storage;
        this.pooled = pooled;
        Frames = frames;
    }

    internal static LabFrameBatch Single(byte[] frame) => new(frame, [frame], pooled: false);
    public void Dispose()
    {
        var value = Interlocked.Exchange(ref storage, null);
        if (value is null) return;
        Array.Clear(Frames);
        if (pooled) ArrayPool<byte>.Shared.Return(value, clearArray: true);
    }
}

internal interface ILabBatchFrameEndpoint : ILabFrameEndpoint
{
    ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token);
    ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token);
}
