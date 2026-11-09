using Kermaria.GatewayBeta;

// Doubles : aucun accès réseau, pilote, service ou certificat réel.
await PumpChecks.Run();
RefusalLogChecks.Run();
Console.WriteLine("Tests synthétiques de la pompe réussis");

internal static class PumpChecks
{
    internal static async Task Run()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var transport = new TestTransport();
        using var device = new TestDevice();
        int valid = 1; bool ready = false; int refused = 0;
        var running = GatewayPacketPump.RunAsync(transport, device,
            frame => frame[0] == 1 ? frame : throw new InvalidDataException(),
            packet => packet, () => { if (Volatile.Read(ref valid) == 0) throw new UnauthorizedAccessException(); },
            state => ready = state, timeout.Token, _ => Interlocked.Increment(ref refused));
        await transport.Frames.Writer.WriteAsync([0], timeout.Token);
        await transport.Frames.Writer.WriteAsync([1], timeout.Token);
        await device.Written.Task.WaitAsync(timeout.Token);
        if (device.Writes != 1 || refused != 1 || !ready) throw new Exception("Filtrage ou disponibilité incorrects");
        Volatile.Write(ref valid, 0);
        try { await running.WaitAsync(timeout.Token); throw new Exception("Expiration non détectée"); }
        catch (UnauthorizedAccessException) { }
        if (ready) throw new Exception("Disponibilité non retirée");
    }

    private sealed class TestTransport : IGatewayTransport
    {
        internal System.Threading.Channels.Channel<byte[]> Frames = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public async ValueTask<byte[]?> ReadAsync(CancellationToken cancellation) => await Frames.Reader.ReadAsync(cancellation);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellation) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
    private sealed class TestDevice : IGatewayDevice
    {
        internal int Writes;
        internal TaskCompletionSource Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public byte[]? Read() => null;
        public bool Write(byte[] packet) { Interlocked.Increment(ref Writes); Written.TrySetResult(); return true; }
        public void Dispose() { }
    }
}
