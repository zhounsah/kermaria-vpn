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
        await BatchChecks();
    }

    private static async Task BatchChecks()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        for (int count = 1; count <= 33; count++)
        {
            var transport = new TestTransport();
            using var device = new TestDevice();
            for (int i = 0; i < count; i++) device.Packets.Writer.TryWrite([(byte)i]);
            using var stop = new CancellationTokenSource();
            var pump = GatewayPacketPump.RunAsync(transport, device, f => f, p => p, () => { }, _ => { }, stop.Token);
            var first = await transport.Batches.Reader.ReadAsync(timeout.Token);
            if (first.Length != Math.Min(count, 32) || !first.Select(f => (int)f[0]).SequenceEqual(Enumerable.Range(0, Math.Min(count, 32))))
                throw new Exception("Drainage groupé ou ordre incorrect");
            if (count == 33)
            {
                var second = await transport.Batches.Reader.ReadAsync(timeout.Token);
                if (second.Length != 1 || second[0][0] != 32) throw new Exception("Borne de 32 ignorée");
            }
            stop.Cancel();
            try { await pump.WaitAsync(timeout.Token); } catch (OperationCanceledException) { }
        }
        {
            var transport = new TestTransport(); using var device = new TestDevice();
            device.Packets.Writer.TryWrite([1]); device.Packets.Writer.TryWrite([2]); device.Packets.Writer.TryWrite([3]);
            int refused = 0;
            using var stop = new CancellationTokenSource();
            var pump = GatewayPacketPump.RunAsync(transport, device, f => f,
                p => p[0] == 2 ? throw new InvalidDataException() : p,
                () => { }, _ => { }, stop.Token, _ => refused++);
            var frames = await transport.Batches.Reader.ReadAsync(timeout.Token);
            if (refused != 1 || !frames.Select(f => f[0]).SequenceEqual(new byte[] { 1, 3 })) throw new Exception("Refus dans le lot");
            stop.Cancel(); try { await pump.WaitAsync(timeout.Token); } catch (OperationCanceledException) { }
        }
        {
            var transport = new TestTransport { BlockWrites = true }; using var device = new TestDevice();
            device.Packets.Writer.TryWrite([1]);
            bool ready = false;
            using var stop = new CancellationTokenSource();
            var pump = GatewayPacketPump.RunAsync(transport, device, f => f, p => p, () => { }, state => ready = state, stop.Token);
            await transport.WriteStarted.Task.WaitAsync(timeout.Token);
            stop.Cancel();
            try { await pump.WaitAsync(timeout.Token); throw new Exception("Annulation ignorée"); }
            catch (OperationCanceledException) { }
            if (!transport.WriteCancelled || transport.Writes != 0 || ready) throw new Exception("Écriture groupée non drainée");
        }
        {
            var transport = new TestTransport(); using var device = new TestDevice();
            device.Packets.Writer.TryWrite([1]); device.Packets.Writer.TryWrite([2]);
            int valid = 1;
            var pump = GatewayPacketPump.RunAsync(transport, device, f => f,
                p => { Volatile.Write(ref valid, 0); return p; },
                () => { if (Volatile.Read(ref valid) == 0) throw new UnauthorizedAccessException(); }, _ => { }, timeout.Token);
            try { await pump.WaitAsync(timeout.Token); throw new Exception("Révocation ignorée"); }
            catch (UnauthorizedAccessException) { }
            if (transport.Writes != 0) throw new Exception("Lot envoyé après révocation");
        }
    }

    private sealed class TestTransport : IGatewayTransport
    {
        internal System.Threading.Channels.Channel<byte[]> Frames = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public async ValueTask<byte[]?> ReadAsync(CancellationToken cancellation) => await Frames.Reader.ReadAsync(cancellation);
        internal int Writes;
        internal TaskCompletionSource Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal System.Threading.Channels.Channel<byte[][]> Batches = System.Threading.Channels.Channel.CreateUnbounded<byte[][]>();
        internal bool BlockWrites;
        internal bool WriteCancelled;
        internal TaskCompletionSource WriteStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken cancellation)
        {
            WriteStarted.TrySetResult();
            if (BlockWrites)
            {
                try { await Task.Delay(Timeout.Infinite, cancellation); }
                catch (OperationCanceledException) { WriteCancelled = true; throw; }
            }
            cancellation.ThrowIfCancellationRequested();
            Interlocked.Add(ref Writes, frames.Count);
            Batches.Writer.TryWrite(frames.Select(frame => frame.ToArray()).ToArray());
            Written.TrySetResult();
        }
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
            if (Interlocked.Increment(ref Reads) >= 2) Waiting.TrySetResult();
            try { return await Packets.Reader.ReadAsync(cancellation); }
            catch (OperationCanceledException) { ReadCancelled = true; throw; }
        }
        internal System.Threading.Channels.Channel<byte[]> Packets = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();
        public byte[]? TryRead() => Packets.Reader.TryRead(out var packet) ? packet : null;
        public bool Write(byte[] packet) { Interlocked.Increment(ref Writes); Written.TrySetResult(); return true; }
        public void Dispose() { }
    }
}
