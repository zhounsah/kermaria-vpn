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
        int valid = 1; bool ready = false; int refused = 0; int outgoingRefused = 0;
        var running = GatewayPacketPump.RunAsync(transport, device,
            frame => frame[0] == 1 ? frame : throw new InvalidDataException(),
            packet => packet[0] == 2 ? throw new InvalidDataException() : packet, () => { if (Volatile.Read(ref valid) == 0) throw new UnauthorizedAccessException(); },
            state => ready = state, timeout.Token, reason => { if (reason == "incoming_policy_denied") Interlocked.Increment(ref refused); else if (reason == "outgoing_policy_denied") Interlocked.Increment(ref outgoingRefused); });
        await transport.Frames.Writer.WriteAsync([0], timeout.Token);
        await transport.Frames.Writer.WriteAsync([1], timeout.Token);
        await device.Written.Task.WaitAsync(timeout.Token);
        if (device.Writes != 1 || refused != 1 || !ready) throw new Exception("Filtrage ou disponibilité incorrects");
        await device.Packets.Writer.WriteAsync([2], timeout.Token);
        await device.Packets.Writer.WriteAsync([3], timeout.Token);
        await transport.Written.Task.WaitAsync(timeout.Token);
        if (outgoingRefused != 1 || transport.Writes != 1) throw new Exception("Politique sortante ignorée");
        await device.Waiting.Task.WaitAsync(timeout.Token);
        int reads = device.Reads;
        await Task.Delay(150, timeout.Token);
        if (device.Reads != reads) throw new Exception("Sondage de l'anneau à vide");
        Volatile.Write(ref valid, 0);
        try { await running.WaitAsync(timeout.Token); throw new Exception("Expiration non détectée"); }
        catch (UnauthorizedAccessException) { }
        if (ready || !device.ReadCancelled) throw new Exception("Disponibilité ou attente non nettoyée");
    }

    private sealed class TestTransport : IGatewayTransport
    {
        internal System.Threading.Channels.Channel<byte[]> Frames = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public async ValueTask<byte[]?> ReadAsync(CancellationToken cancellation) => await Frames.Reader.ReadAsync(cancellation);
        internal int Writes;
        internal TaskCompletionSource Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellation) { Interlocked.Increment(ref Writes); Written.TrySetResult(); return ValueTask.CompletedTask; }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
    private sealed class TestDevice : IGatewayDevice
    {
        internal int Writes;
        internal TaskCompletionSource Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Reads;
        internal bool ReadCancelled;
        internal TaskCompletionSource Waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async ValueTask<byte[]> ReadAsync(CancellationToken cancellation)
        {
            if (Interlocked.Increment(ref Reads) >= 3) Waiting.TrySetResult();
            try { return await Packets.Reader.ReadAsync(cancellation); }
            catch (OperationCanceledException) { ReadCancelled = true; throw; }
        }
        internal System.Threading.Channels.Channel<byte[]> Packets = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public bool Write(byte[] packet) { Interlocked.Increment(ref Writes); Written.TrySetResult(); return true; }
        public void Dispose() { }
    }
}
