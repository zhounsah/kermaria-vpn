using System.IO;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class FrameBridgeLabTests
{
    private sealed class Endpoint(FrameBridgeBinding binding) : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding { get; } = binding;
        public readonly Channel<byte[]?> Input = Channel.CreateUnbounded<byte[]?>();
        public readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public int Reads;
        public TaskCompletionSource? WriteGate;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        {
            Interlocked.Increment(ref Reads);
            return await Input.Reader.ReadAsync(token);
        }
        public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            if (WriteGate is not null) await WriteGate.Task.WaitAsync(token);
            await Output.Writer.WriteAsync(frame.ToArray(), token);
        }
    }

    internal static async Task RunAsync()
    {
        var binding = new FrameBridgeBinding("instance-a", "org-a", "hub-a", "session-a", 1);
        var adapter = new Endpoint(binding);
        var transport = new Endpoint(binding);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var run = FrameBridgeLab.RunAsync(binding, adapter, transport, timeout.Token);
        var tx = Enumerable.Repeat((byte)0x12, 60).ToArray();
        var rx = Enumerable.Repeat((byte)0x34, DriverProtocolLab.MaximumAccessFrame).ToArray();
        await adapter.Input.Writer.WriteAsync(tx);
        await transport.Input.Writer.WriteAsync(rx);
        Check((await transport.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(tx), "TX");
        Check((await adapter.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(rx), "RX");
        await adapter.Input.Writer.WriteAsync(null);
        await ExpectFailure<IOException>(run);

        foreach (var wrong in new[] { binding with { Instance = "other" }, binding with { Organization = "other" }, binding with { Hub = "other" }, binding with { Session = "other" }, binding with { Generation = 2 } })
        {
            var mismatched = new Endpoint(wrong);
            await ExpectFailure<InvalidOperationException>(FrameBridgeLab.RunAsync(binding, mismatched, new Endpoint(binding), timeout.Token));
            Check(mismatched.Reads == 0, "mismatch started reading");
        }
        await ExpectFailure<InvalidOperationException>(FrameBridgeLab.RunAsync(binding with { Generation = 0 }, new Endpoint(binding), new Endpoint(binding), timeout.Token));
        foreach (int size in new[] { 0, 59, 1515, 1518, 1519 })
        {
            adapter = new Endpoint(binding); transport = new Endpoint(binding);
            run = FrameBridgeLab.RunAsync(binding, adapter, transport, timeout.Token);
            await adapter.Input.Writer.WriteAsync(new byte[size]);
            await ExpectFailure<InvalidDataException>(run);
            Check(!transport.Output.Reader.TryRead(out _), "invalid frame forwarded");
        }
        foreach (var tag in new[] { (byte)0x81, (byte)0x88 })
        {
            adapter = new Endpoint(binding); transport = new Endpoint(binding);
            run = FrameBridgeLab.RunAsync(binding, adapter, transport, timeout.Token);
            var tagged = new byte[60]; tagged[12] = tag; tagged[13] = tag == 0x81 ? (byte)0x00 : (byte)0xa8;
            await transport.Input.Writer.WriteAsync(tagged);
            await ExpectFailure<InvalidDataException>(run);
            Check(!adapter.Output.Reader.TryRead(out _), "VLAN frame forwarded to miniport");
        }
        adapter = new Endpoint(binding); transport = new Endpoint(binding) { WriteGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        using var stop = new CancellationTokenSource();
        run = FrameBridgeLab.RunAsync(binding, adapter, transport, stop.Token);
        await adapter.Input.Writer.WriteAsync(new byte[60]);
        await adapter.Input.Writer.WriteAsync(new byte[60]);
        while (Volatile.Read(ref adapter.Reads) == 0) await Task.Delay(1, timeout.Token);
        Check(adapter.Reads == 1, "backpressure allowed a second read");
        stop.Cancel();
        await ExpectFailure<OperationCanceledException>(run);
        Check(!transport.Output.Reader.TryRead(out _), "cancelled write forwarded");
        Console.WriteLine("OK: LAB_ONLY bidirectional pump, binding, size, backpressure, disconnect and cancellation (mock endpoints)");
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task ExpectFailure<T>(Task task) where T : Exception
    {
        try { await task; } catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }
}


