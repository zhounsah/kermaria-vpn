using System.Buffers.Binary;

namespace Kermaria.Agent;

// Frame adapter for a previously approved TAP device. Does not install or open drivers.
internal sealed class TapWindows6FrameTransport : IAsyncDisposable
{
    internal const int MinFrameLength = 14;
    internal const int MaxFrameLength = 1518;
    private readonly Stream device;
    private readonly Func<bool> authorized;
    private readonly SemaphoreSlim reader = new(1, 1);
    // One exclusive reader. The extra byte detects overlong TAP frames.
    private readonly byte[] readBuffer = new byte[MaxFrameLength + 1];
    private readonly SemaphoreSlim writer = new(1, 1);
    private readonly bool leaveOpen;
    private int closed;

    internal TapWindows6FrameTransport(Stream device, Func<bool> authorized, bool leaveOpen = false)
    {
        this.device = device ?? throw new ArgumentNullException(nameof(device));
        this.authorized = authorized ?? throw new ArgumentNullException(nameof(authorized));
        this.leaveOpen = leaveOpen;
        if (!device.CanRead || !device.CanWrite)
            throw new ArgumentException("A bidirectional TAP stream is required.", nameof(device));
    }

    internal static void ValidateFrame(ReadOnlySpan<byte> frame)
    {
        if (frame.Length is < MinFrameLength or > MaxFrameLength)
            throw new InvalidDataException("Invalid Ethernet frame length.");

        ushort type = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
        int payloadOffset = 14;
        if (type is 0x8100 or 0x88A8)
        {
            if (frame.Length < 18)
                throw new InvalidDataException("Incomplete VLAN header.");
            type = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(16, 2));
            payloadOffset = 18;
        }

        if (type is > 1500 and < 1536 || type <= 1500 && frame.Length - payloadOffset < type)
            throw new InvalidDataException("Invalid Ethernet length or EtherType.");

        bool sourcePresent = false;
        for (int i = 6; i < 12; i++) sourcePresent |= frame[i] != 0;
        if ((frame[6] & 1) != 0 || !sourcePresent)
            throw new InvalidDataException("Source MAC must be nonzero unicast.");
        // Destination broadcast/multicast is preserved for ARP/DHCP.
    }

    private void RequireAuthorization()
    {
        if (Volatile.Read(ref closed) != 0)
            throw new ObjectDisposedException(nameof(TapWindows6FrameTransport));
        if (!authorized())
            throw new UnauthorizedAccessException("No approved Ethernet session.");
    }

    internal async ValueTask<byte[]> ReceiveAsync(CancellationToken stop)
    {
        await reader.WaitAsync(stop).ConfigureAwait(false);
        int bytesToClear = readBuffer.Length;
        try
        {
            RequireAuthorization();
            // A TAP device read yields exactly one Ethernet frame.
            int count = await device.ReadAsync(readBuffer, stop).ConfigureAwait(false);
            RequireAuthorization();
            if (count == 0) throw new EndOfStreamException("TAP device closed.");
            ValidateFrame(readBuffer.AsSpan(0, count));
            bytesToClear = count;
            return readBuffer.AsSpan(0, count).ToArray();
        }
        finally
        {
            // A failed read can have changed memory without reporting a count.
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(readBuffer.AsSpan(0, bytesToClear));
            reader.Release();
        }
    }

    internal async ValueTask SendAsync(ReadOnlyMemory<byte> frame, CancellationToken stop)
    {
        ValidateFrame(frame.Span);
        await writer.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            RequireAuthorization();
            await device.WriteAsync(frame, stop).ConfigureAwait(false);
            RequireAuthorization();
        }
        finally { writer.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0)
            if (!leaveOpen) await device.DisposeAsync().ConfigureAwait(false);
    }
}
