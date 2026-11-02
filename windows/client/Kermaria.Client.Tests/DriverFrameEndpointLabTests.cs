using System.Buffers.Binary;
using System.IO;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class DriverFrameEndpointLabTests
{
    private sealed class FakeIo : IDriverControlIoLab
    {
        internal int EmptyLeft = 2, TxCalls, RxCalls;
        internal uint InvalidTxLength;
        internal bool InjectTaggedTx;
        internal bool OneShot;
        internal byte[]? LastRx;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(input.AsSpan(0, 4).SequenceEqual("KVK1"u8) && input[4] == 1 &&
                input.AsSpan(8, 16).SequenceEqual(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray()) &&
                input.AsSpan(24, 16).SequenceEqual(OrganizationTagLab.ForId("org-a")) &&
                BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(40)) == 7, "binding bytes");
            if (code == DriverFrameEndpointLab.TxPullCode)
            {
                ++TxCalls;
                Check(input.Length == 56 && input[5] == 1 && output?.Length == DriverProtocolLab.MaximumAccessFrame, "TX request");
                if (EmptyLeft-- > 0) return 0;
                if (InvalidTxLength != 0) return InvalidTxLength;
                Array.Fill(output!, (byte)0x42, 0, 64);
                if (InjectTaggedTx) { output![12] = 0x81; output[13] = 0; }
                if (OneShot) EmptyLeft = int.MaxValue;
                return 64;
            }
            if (code == DriverFrameEndpointLab.RxPushCode)
            {
                Check(input.Length == 120 && input[5] == 2 && output is null &&
                    BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48)) == 64, "RX request");
                LastRx = input.AsSpan(56).ToArray();
                Interlocked.Increment(ref RxCalls);
                return 999; // No output: Win32 bytesReturned is not used.
            }
            throw new Exception("Unexpected IOCTL");
        }
        public void Dispose() { }
    }
    private sealed class Transport(FrameBridgeBinding binding) : ILabFrameEndpoint
    {
        internal readonly Channel<byte[]> Incoming = Channel.CreateUnbounded<byte[]>();
        internal readonly Channel<byte[]> Outgoing = Channel.CreateUnbounded<byte[]>();
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) => await Incoming.Reader.ReadAsync(token);
        public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) =>
            await Outgoing.Writer.WriteAsync(frame.ToArray(), token);
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    internal static async Task RunAsync()
    {
        var identity = new DriverIdentityLab(42, 7, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1]);
        var io = new FakeIo();
        await using var endpoint = new DriverFrameEndpointLab(io, identity, "org-a", "hub-a", "session-a");
        Check(endpoint.Binding.Instance == Convert.ToHexString(identity.InstanceId.Span) &&
            endpoint.Binding.Generation == 7 && endpoint.Binding.Organization == "org-a", "endpoint binding");
        var frame = await endpoint.ReadAsync(CancellationToken.None);
        Check(frame is { Length: 64 } && frame.All(b => b == 0x42) && io.TxCalls == 3, "empty poll and TX frame");
        await endpoint.WriteAsync(Enumerable.Repeat((byte)0x43, 64).ToArray(), CancellationToken.None);
        Check(io.RxCalls == 1 && io.LastRx is { Length: 64 } && io.LastRx.All(b => b == 0x43), "RX frame");
        try { await endpoint.WriteAsync(new byte[59], CancellationToken.None); throw new Exception("short RX accepted"); }
        catch (InvalidDataException) { }
        var oversizedRx = new byte[1515];
        try { await endpoint.WriteAsync(oversizedRx, CancellationToken.None); throw new Exception("oversized RX accepted"); }
        catch (InvalidDataException) { }
        var vlanRx = new byte[60]; vlanRx[12] = 0x81; vlanRx[13] = 0x00;
        try { await endpoint.WriteAsync(vlanRx, CancellationToken.None); throw new Exception("VLAN RX accepted"); }
        catch (InvalidDataException) { }
        Check(io.RxCalls == 1, "invalid RX reached IOCTL");
        io.InjectTaggedTx = true;
        await Reject<InvalidDataException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
        io.InjectTaggedTx = false;
        io.InvalidTxLength = 1515;
        await Reject<InvalidDataException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
        io.InvalidTxLength = 1519;
        await Reject<InvalidDataException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
        io.InvalidTxLength = 0; io.EmptyLeft = int.MaxValue;
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(25));
        await Reject<OperationCanceledException>(endpoint.ReadAsync(stop.Token).AsTask());
        await endpoint.DisposeAsync();
        await Reject<ObjectDisposedException>(endpoint.ReadAsync(CancellationToken.None).AsTask());
        try { await endpoint.WriteAsync(new byte[60], CancellationToken.None); throw new Exception("disposed RX accepted"); }
        catch (ObjectDisposedException) { }
        var integrationIo = new FakeIo { EmptyLeft = 0, OneShot = true };
        await using var integrationDriver = new DriverFrameEndpointLab(integrationIo, identity, "org-a", "hub-a", "session-a");
        var transport = new Transport(integrationDriver.Binding);
        using var integrationStop = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var pump = FrameBridgeLab.RunAsync(integrationDriver.Binding, integrationDriver, transport, integrationStop.Token);
        await transport.Incoming.Writer.WriteAsync(Enumerable.Repeat((byte)0x43, 64).ToArray());
        Check((await transport.Outgoing.Reader.ReadAsync(integrationStop.Token)).All(b => b == 0x42), "IOCTL TX did not reach transport");
        while (Volatile.Read(ref integrationIo.RxCalls) == 0) await Task.Delay(1, integrationStop.Token);
        Check(integrationIo.LastRx is { Length: 64 } && integrationIo.LastRx.All(b => b == 0x43), "transport RX did not reach IOCTL");
        integrationStop.Cancel();
        await Reject<OperationCanceledException>(pump);
        Console.WriteLine("OK: LAB_ONLY KVK1 TX empty/poll, raw frame, RX, invalid length and cancellation (mock IOCTL)");
    }
}
