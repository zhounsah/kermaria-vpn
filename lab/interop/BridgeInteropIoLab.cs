using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using Kermaria.Agent;

// Fake METHOD_BUFFERED driver endpoint for the actual QUIC bridge exercise.
// It never opens a device, changes an adapter or claims NDIS functionality.
internal sealed class BridgeInteropIoLab : IDriverControlIoLab
{
    internal static readonly byte[] InstanceId = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private readonly ConcurrentQueue<byte[]> tx = new();
    private int receivedExpectedFrame, txFrames;
    internal bool ReceivedExpectedFrame => Volatile.Read(ref receivedExpectedFrame) == 1;
    internal int TxFrames => Volatile.Read(ref txFrames);
    internal BridgeInteropIoLab() => tx.Enqueue(Enumerable.Repeat((byte)0x42, 64).ToArray());

    public uint Call(uint code, byte[] input, byte[]? output)
    {
        if (input.Length < DriverProtocolLab.HeaderSize ||
            !input.AsSpan(0, 4).SequenceEqual("KVK1"u8) || input[4] != 1 ||
            !input.AsSpan(8, 16).SequenceEqual(InstanceId) ||
            !input.AsSpan(24, 16).SequenceEqual(OrganizationTagLab.ForId("lab-org")) ||
            BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(40)) != 7)
            throw new InvalidDataException("Liaison KVK1 fictive invalide");
        if (code == DriverFrameEndpointLab.TxPullCode)
        {
            if (input.Length != 56 || input[5] != 1 || output?.Length != 1518)
                throw new InvalidDataException("TX fictif invalide");
            if (!tx.TryDequeue(out var frame)) return 0;
            frame.CopyTo(output, 0);
            Interlocked.Increment(ref txFrames);
            return (uint)frame.Length;
        }
        if (code == DriverFrameEndpointLab.RxPushCode)
        {
            if (input.Length != 120 || input[5] != 2 || output is not null ||
                BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48)) != 64 ||
                !input.AsSpan(56).SequenceEqual(Enumerable.Repeat((byte)0x43, 64).ToArray()))
                throw new InvalidDataException("RX fictif invalide");
            Interlocked.Exchange(ref receivedExpectedFrame, 1);
            tx.Enqueue(Enumerable.Repeat((byte)0x44, 64).ToArray());
            return 0;
        }
        throw new InvalidDataException("IOCTL fictif inconnu");
    }
    public void Dispose() { }
}
