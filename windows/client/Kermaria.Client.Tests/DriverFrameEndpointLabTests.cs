using System.Buffers.Binary;
using System.IO;
using System.Threading.Channels;
using System.ComponentModel;
using Kermaria.Agent;

internal static class DriverFrameEndpointLabTests
{
    private sealed class V2Io : IDriverDataV2IoLab
    {
        internal int TxCalls, RxCalls, Busy, Error;
        internal bool Disposed, Produce;
        internal ManualResetEventSlim? BlockTx, TxEntered;
        internal readonly EventWaitHandle Signal = new(false, EventResetMode.ManualReset);
        internal byte[]? PreviousRequest;
        internal void ProducerSignal() { Produce = true; Signal.Set(); }
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (code == DriverDataV2Lab.NotifyCode) { if (Produce) Signal.Set(); return 0; }
            if (code == DriverDataV2Lab.TxCode)
            {
                Interlocked.Increment(ref TxCalls);
                TxEntered?.Set(); BlockTx?.Wait();
                Array.Clear(output!, 0, 80);
                "KVR2"u8.CopyTo(output!); output![4] = 2; output[6] = 1;
                if (!Produce) return 16;
                Produce = false; Signal.Reset();
                output[8] = 1; output[12] = 64; output[16] = 60;
                return 80;
            }
            if (code == DriverDataV2Lab.RxCode)
            {
                Interlocked.Increment(ref RxCalls);
                if (PreviousRequest is not null) Check(PreviousRequest.AsSpan().SequenceEqual(input), "retry changed batch");
                PreviousRequest = (byte[])input.Clone();
                if (Error != 0) throw new IOException("test", new Win32Exception(Error));
                if (Busy-- > 0) throw new IOException("busy", new Win32Exception(170));
                "KVR2"u8.CopyTo(output!); output![4] = 2; output[6] = 2; output[8] = input[48]; return 16;
            }
            throw new Exception("Unexpected IOCTL v2");
        }
        public void Dispose() => Disposed = true;
    }
    private sealed class BufferedIo : IDriverDataV2IoLab, IDriverControlBufferIoLab
    {
        internal int RxCalls, TxCalls, Busy;
        internal readonly EventWaitHandle Signal = new(false, EventResetMode.ManualReset);
        internal byte[]? Previous;
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(code == DriverDataV2Lab.NotifyCode, "batch bypassed buffered call");
            Signal.Set(); // Des trames sont déjà en file lors de l'enregistrement.
            return 0;
        }
        public uint CallBuffered(uint code, byte[] input, int inputLength, byte[]? output, int outputCapacity)
        {
            if (code == DriverDataV2Lab.TxCode)
            {
                TxCalls++;
                ArgumentNullException.ThrowIfNull(output);
                Check(inputLength == 64 && outputCapacity == 97168 && output.Length >= outputCapacity, "TX capacity");
                Array.Clear(output, 0, 16); "KVR2"u8.CopyTo(output); output[4] = 2; output[6] = 1;
                output[8] = 64; BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(12), 97152);
                int pos = 16;
                for (int i = 0; i < 64; i++) { BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(pos), 1514); pos += 4; output.AsSpan(pos, 1514).Clear(); pos += 1514; }
                Signal.Reset();
                return (uint)pos;
            }
            Check(code == DriverDataV2Lab.RxCode && inputLength == 97216 && input.Length >= inputLength && outputCapacity == 16, "RX bounds");
            Check(BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48)) == 64 && BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(52)) == 97152, "RX header");
            if (Previous is not null) Check(ReferenceEquals(Previous, input), "retry must reuse pooled buffer");
            RxCalls++;
            if (Busy-- > 0) { Previous = input; throw new IOException("busy", new Win32Exception(170)); }
            Previous = null; Array.Clear(output!, 0, 16); "KVR2"u8.CopyTo(output!); output![4] = 2; output[6] = 2; output[8] = 64; return 16;
        }
        public void Dispose() { }
    }
    private sealed class QueuedTxIo : IDriverDataV2IoLab, IDriverControlBufferIoLab
    {
        internal readonly EventWaitHandle Signal = new(false, EventResetMode.ManualReset);
        internal readonly Queue<byte[]> Queue = new();
        internal readonly List<int> Capacities = [];
        internal int Calls, Consumed, ShortCalls, DenyCode;
        internal void Produce(params byte[][] frames)
        {
            foreach (var frame in frames) Queue.Enqueue(frame);
            if (Queue.Count != 0) Signal.Set();
        }
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            Check(code == DriverDataV2Lab.NotifyCode, "unexpected non-buffered call");
            if (Queue.Count != 0) Signal.Set();
            return 0;
        }
        public uint CallBuffered(uint code, byte[] input, int inputLength, byte[]? output, int outputCapacity)
        {
            ArgumentNullException.ThrowIfNull(output);
            Check(code == DriverDataV2Lab.TxCode && inputLength == 64, "invalid TX call");
            Calls++; Capacities.Add(outputCapacity);
            if (DenyCode != 0) throw new IOException("denied", new Win32Exception(DenyCode));
            int limit = (int)BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(48));
            var frames = Queue.Take(limit).ToArray();
            int required = 16 + frames.Sum(frame => 4 + frame.Length);
            if (required > outputCapacity) { ShortCalls++; throw new IOException("short", new Win32Exception(122)); }
            output.AsSpan(0, required).Clear(); "KVR2"u8.CopyTo(output); output[4] = 2; output[6] = 1;
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8), (uint)frames.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(12), (uint)(required - 16));
            int pos = 16;
            foreach (var frame in frames)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(pos), (uint)frame.Length);
                pos += 4; frame.CopyTo(output, pos); pos += frame.Length;
                Queue.Dequeue(); Consumed++;
            }
            if (Queue.Count == 0) Signal.Reset();
            return (uint)required;
        }
        public void Dispose() { }
    }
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
    private static async Task RejectClosed(Task task)
    { try { await task; } catch (OperationCanceledException) { return; } catch (ObjectDisposedException) { return; } throw new Exception("Expected cancellation or closure"); }
    internal static async Task RunAsync()
    {
        var identity = new DriverIdentityLab(42, 7, Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), [2, 0, 0, 0, 0, 1]);
        await RunV2Async(identity);
        await RunBufferedAsync(identity);
        await RunAdaptiveTxAsync(identity);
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

    private static async Task RunV2Async(DriverIdentityLab identity)
    {
        var io = new V2Io();
        var endpoint = new DriverFrameEndpointLab(io, identity, "org-a", "hub-a", "session-a", new(true, 32, () => io.Signal));
        using var cancel = new CancellationTokenSource();
        var waiting = endpoint.ReadBatchAsync(32, cancel.Token).AsTask();
        await Task.Delay(30);
        Check(io.TxCalls == 0 && endpoint.DirectionResponsive(true), "idle should wait without IOCTL");
        io.ProducerSignal();
        using (var batch = await waiting.WaitAsync(TimeSpan.FromSeconds(2))) Check(batch.Count == 1 && batch.Frames[0].Length == 60, "event TX");
        var canceled = endpoint.ReadBatchAsync(32, cancel.Token).AsTask();
        cancel.Cancel(); await Reject<OperationCanceledException>(canceled);
        Check(io.TxCalls == 1, "cancellation before signal issued TX");
        io.Busy = 1;
        await endpoint.WriteBatchAsync(new ReadOnlyMemory<byte>[] { new byte[60] }, CancellationToken.None);
        Check(io.RxCalls == 2, "busy retry");
        io.Error = 5; io.PreviousRequest = null;
        await Reject<IOException>(endpoint.WriteBatchAsync(new ReadOnlyMemory<byte>[] { new byte[60] }, CancellationToken.None).AsTask());
        Check(io.RxCalls == 3, "access denied retry");
        var pending = endpoint.ReadBatchAsync(32, CancellationToken.None).AsTask();
        await endpoint.DisposeAsync();
        await RejectClosed(pending);
        Check(!io.Disposed, "borrowed control closed");
        var blockedIo = new V2Io { BlockTx = new(false), TxEntered = new(false), Produce = true };
        var blockedEndpoint = new DriverFrameEndpointLab(blockedIo, identity, "org-a", "hub-a", "session-a", new(true, 32, () => blockedIo.Signal));
        var blocked = blockedEndpoint.ReadBatchAsync(32, CancellationToken.None).AsTask();
        Check(blockedIo.TxEntered.Wait(TimeSpan.FromSeconds(2)), "TX never entered");
        await Task.Delay(1100);
        Check(!blockedEndpoint.DirectionResponsive(true), "blocked IOCTL marked responsive");
        var disposal = blockedEndpoint.DisposeAsync().AsTask();
        Check(!disposal.IsCompleted, "dispose did not drain IOCTL");
        blockedIo.BlockTx.Set();
        await RejectClosed(blocked);
        await disposal.WaitAsync(TimeSpan.FromSeconds(2));
        Check(!blockedIo.Disposed, "blocked endpoint closed borrowed control");
        blockedIo.BlockTx.Dispose(); blockedIo.TxEntered.Dispose();
    }
    private static async Task RunBufferedAsync(DriverIdentityLab identity)
    {
        var io = new BufferedIo();
        await using var endpoint = new DriverFrameEndpointLab(io, identity, "org-a", "hub-a", "session-a", new(true, 64, () => io.Signal));
        using (var batch = await endpoint.ReadBatchAsync(64, CancellationToken.None))
            Check(batch.Count == 64 && batch.Frames.All(frame => frame.Length == 1514), "64 TX frames");
        var frame = new byte[1514];
        var frames = Enumerable.Repeat<ReadOnlyMemory<byte>>(frame, 64).ToArray();
        io.Busy = 1;
        await endpoint.WriteBatchAsync(frames, CancellationToken.None);
        Check(io.RxCalls == 2 && io.TxCalls == 1, "batch retry count");
        for (int i = 0; i < 10; i++) await endpoint.WriteBatchAsync(frames, CancellationToken.None);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 50; i++)
        {
            var operation = endpoint.WriteBatchAsync(frames, CancellationToken.None);
            Check(operation.IsCompletedSuccessfully, "allocation test must stay synchronous");
            operation.GetAwaiter().GetResult();
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Check(allocated < 500000, $"per-batch allocation too large: {allocated}");
        io.Busy = int.MaxValue;
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Reject<OperationCanceledException>(endpoint.WriteBatchAsync(frames, stop.Token).AsTask());
        io.Previous = null;
        var started = System.Diagnostics.Stopwatch.StartNew();
        await Reject<IOException>(endpoint.WriteBatchAsync(frames, CancellationToken.None).AsTask());
        Check(started.Elapsed < TimeSpan.FromSeconds(3), "busy retries exceeded bound");
    }
    private static async Task RunAdaptiveTxAsync(DriverIdentityLab identity)
    {
        var io = new QueuedTxIo();
        io.Produce(Enumerable.Repeat((byte)0x11, 60).ToArray(), Enumerable.Repeat((byte)0x22, 60).ToArray());
        await using var endpoint = new DriverFrameEndpointLab(io, identity, "org-a", "hub-a", "session-a", new(true, 32, () => io.Signal));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using (var small = await endpoint.ReadBatchAsync(32, timeout.Token))
            Check(small.Count == 2 && small.Frames[0].Span[0] == 0x11 && small.Frames[1].Span[0] == 0x22, "initial queued ACK frames");
        Check(io.Capacities.SequenceEqual(new[] { 16 + 32 * (4 + 1514) }) && io.Consumed == 2, "initial TX capacity");
        io.Produce(Enumerable.Repeat((byte)0x31, 1514).ToArray(), Enumerable.Repeat((byte)0x32, 1514).ToArray(),
            Enumerable.Repeat((byte)0x33, 1514).ToArray(), Enumerable.Repeat((byte)0x34, 1514).ToArray());
        var large = await endpoint.ReadBatchAsync(32, timeout.Token);
        Check(large.Count == 4 && large.Frames.Select(f => f.Span[0]).SequenceEqual(new byte[] { 0x31, 0x32, 0x33, 0x34 }), "large batch preserved");
        Check(io.Capacities.SequenceEqual(new[] { 48592, 4240, 48592 }) && io.ShortCalls == 1 && io.Consumed == 6 && io.Queue.Count == 0,
            "short retry must grow and consume queue once");
        large.Dispose();
        Check(large.Frames.All(f => f.IsEmpty), "owned frames were not drained on dispose");
        io.Produce(new byte[60]); io.DenyCode = 5;
        int before = io.Calls;
        try { using var ignored = await endpoint.ReadBatchAsync(32, timeout.Token); throw new Exception("access denied accepted"); }
        catch (IOException error) when (error.InnerException is Win32Exception { NativeErrorCode: 5 }) { }
        Check(io.Calls == before + 1 && io.Queue.Count == 1 && io.Consumed == 6, "access denied must be terminal and not consume");
        io.DenyCode = 0;
        using (var remaining = await endpoint.ReadBatchAsync(32, timeout.Token)) Check(remaining.Count == 1 && io.Consumed == 7, "queue preserved after denial");
        io.Produce(Enumerable.Repeat((byte)0x41, 60).ToArray(), Enumerable.Repeat((byte)0x42, 60).ToArray());
        using (var first = await endpoint.ReadBatchAsync(1, timeout.Token)) Check(first.Frames[0].Span[0] == 0x41, "first queued frame");
        Check(io.Signal.WaitOne(0), "event reset while queue still contains a frame");
        using (var second = await endpoint.ReadBatchAsync(1, timeout.Token)) Check(second.Frames[0].Span[0] == 0x42, "level event must drain remaining frame");
        Check(!io.Signal.WaitOne(0) && io.Queue.Count == 0, "event must reset only after drain");
    }
}
