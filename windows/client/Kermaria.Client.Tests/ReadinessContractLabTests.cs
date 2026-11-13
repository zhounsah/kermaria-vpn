using System.IO;
using System.Buffers.Binary;
using Kermaria.Agent;

internal static class ReadinessContractLabTests
{
    private static void Check(bool condition, string text) { if (!condition) throw new Exception(text); }
    private static void Reject<T>(Action action) where T : Exception
    { try { action(); } catch (T) { return; } throw new Exception("refus attendu " + typeof(T).Name); }
    internal static async Task RunAsync()
    {
        var nonce = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var session = Enumerable.Range(17, 16).Select(i => (byte)i).ToArray();
        var query = ReadinessContractLab.EncodeEpochQuery(nonce);
        Check(ReadinessContractLab.QueryIoctl == 0x22e028 && query.Length == 24 &&
              query.AsSpan(0,8).SequenceEqual("KVE1\u0001\0\0\0"u8) && query.AsSpan(8).SequenceEqual(nonce), "requête KVE1");
        Reject<ArgumentException>(() => ReadinessContractLab.EncodeEpochQuery(new byte[16]));
        var reply = new byte[32]; "KVE0\u0001\0\0\0"u8.CopyTo(reply);
        BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(8), 3);
        BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt64LittleEndian(reply.AsSpan(24), 44);
        var snapshot = ReadinessContractLab.ParseEpochResponse(reply, 32, 2, 44);
        Check(snapshot.Epoch == 3 && snapshot.Generation == 2 && snapshot.Deadline == 44, "instantané KVE0");
        foreach (int offset in new[] { 0, 4, 5, 6, 7 })
        {
            var invalid = (byte[])reply.Clone(); invalid[offset] ^= 0x80;
            Reject<InvalidDataException>(() => ReadinessContractLab.ParseEpochResponse(invalid, 32, 2, 44));
        }
        Reject<InvalidDataException>(() => ReadinessContractLab.ParseEpochResponse(reply, 31, 2, 44));
        Reject<InvalidDataException>(() => ReadinessContractLab.ParseEpochResponse(reply, 32, 1, 44));
        Reject<InvalidDataException>(() => ReadinessContractLab.ParseEpochResponse(reply, 32, 2, 45));
        var zeroEpoch = (byte[])reply.Clone(); Array.Clear(zeroEpoch, 8, 8);
        Reject<InvalidDataException>(() => ReadinessContractLab.ParseEpochResponse(zeroEpoch, 32, 2, 44));
        var vector = ReadinessContractLab.Encode(0x0102030405060708, 2, 3, nonce, session);
        Check(ReadinessContractLab.Ioctl == 0x22a024 && vector.Length == 72, "code ou taille KVL1");
        var decoded = ReadinessContractLab.Parse(vector);
        Check(decoded.Luid == 0x0102030405060708 && decoded.Generation == 2 && decoded.Epoch == 3 &&
            decoded.LeaseNonce.SequenceEqual(nonce) && decoded.SessionId.SequenceEqual(session), "décodage KVL1");
        foreach (var offset in new[] { 0, 4, 5, 6, 7, 64, 65, 66, 67, 68, 69, 70, 71 })
        {
            var invalid = (byte[])vector.Clone(); invalid[offset] ^= 0x80;
            Reject<InvalidDataException>(() => ReadinessContractLab.Parse(invalid));
        }
        foreach (var (offset, size) in new[] { (8,8), (16,8), (24,8), (32,16), (48,16) })
        {
            var invalid = (byte[])vector.Clone(); Array.Clear(invalid, offset, size);
            Reject<InvalidDataException>(() => ReadinessContractLab.Parse(invalid));
        }
        Reject<InvalidDataException>(() => ReadinessContractLab.Parse(vector[..71]));
        Reject<ArgumentException>(() => ReadinessContractLab.Encode(1,2,3,new byte[16],session));
        var sent = false;
        Reject<NotSupportedException>(() => ReadinessContractLab.Negotiate("KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8, _ => sent = true));
        Check(!sent, "KVL1 envoyé sans capacité ni epoch");
        Reject<InvalidDataException>(() => ReadinessContractLab.Negotiate(new byte[16], _ => sent = true));
        Reject<NotSupportedException>(() => ReadinessContractLab.RequireAck([]));
        Reject<InvalidDataException>(() => ReadinessContractLab.RequireAck([1]));
        var outputPath = Environment.GetEnvironmentVariable("KVPN_LAB_KVL1_VECTOR_PATH");
        if (!string.IsNullOrEmpty(outputPath)) File.WriteAllBytes(outputPath, vector);

        var loss = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int started = 0, drained = 0;
        async Task Pump(CancellationToken token)
        {
            Interlocked.Increment(ref started);
            try { await Task.Delay(Timeout.Infinite, token); }
            finally { Interlocked.Increment(ref drained); }
        }
        await using (var pumps = new PreparedFramePumpsLab(Pump, Pump, loss.Task, CancellationToken.None))
        {
            await pumps.Reserved.WaitAsync(TimeSpan.FromSeconds(3));
            Check(pumps.DirectionsPresent, "deux directions réservées mais absentes");
            Check(started == 0, "pompe démarrée avant admission");
            pumps.ReleaseAfterAck();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            while (Volatile.Read(ref started) != 2) await Task.Delay(1, deadline.Token);
            loss.TrySetResult();
            try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("perte QUIC non propagée"); }
            catch (IOException) { }
            Check(drained == 2, "pompes non drainées après perte QUIC simulée");
            Check(!pumps.DirectionsPresent, "présence conservée après perte QUIC");
            Reject<InvalidOperationException>(pumps.ReleaseAfterAck);
        }
        // A reservation that has not returned cannot be counted as a live
        // direction. Cancellation must wait for the blocked owner before exit.
        using (var registrationGate = new ManualResetEventSlim())
        using (var shutdown = new CancellationTokenSource())
        {
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int reservations = 0, cancellations = 0;
            await using var pumps = new PreparedFramePumpsLab(Pump, Pump,
                new TaskCompletionSource().Task, shutdown.Token,
                tx => { if (tx) { entered.TrySetResult(); registrationGate.Wait(); }
                    Interlocked.Increment(ref reservations); },
                () => Interlocked.Increment(ref cancellations));
            try
            {
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                Check(!pumps.Reserved.IsCompleted, "réservation bloquée comptée disponible");
                Check(!pumps.DirectionsPresent, "direction bloquée comptée présente");
                Reject<InvalidOperationException>(pumps.ReleaseAfterAck);
                shutdown.Cancel();
                await Task.Delay(20);
                Check(!pumps.Completion.IsCompleted, "propriétaire KPR1 libéré avant retour IOCTL");
            }
            finally { registrationGate.Set(); }
            try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); } catch (OperationCanceledException) { }
            Check(cancellations == 1 && reservations <= 2 && started == 2,
                "annulation ou drainage d'une réservation bloquée incorrect");
        }
        {
            int cancellations = 0;
            await using var pumps = new PreparedFramePumpsLab(Pump, Pump,
                new TaskCompletionSource().Task, CancellationToken.None,
                tx => { if (tx) throw new IOException("KPR1 refusé"); },
                () => Interlocked.Increment(ref cancellations));
            try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("échec KPR1 ignoré"); }
            catch (IOException) { }
            Check(!pumps.Reserved.IsCompletedSuccessfully && cancellations == 1 && started == 2,
                "worker absent admis ou KPC1 non tenté");
            Check(!pumps.DirectionsPresent, "worker refusé compté présent");
            Reject<InvalidOperationException>(pumps.ReleaseAfterAck);
        }
        {
            int txSamples = 0, cancellations = 0;
            await using var pumps = new PreparedFramePumpsLab(Pump, Pump,
                new TaskCompletionSource().Task, CancellationToken.None,
                _ => { }, () => Interlocked.Increment(ref cancellations),
                tx => { if (tx && Interlocked.Increment(ref txSamples) == 2)
                    throw new IOException("KPH1 TX perdu"); });
            await pumps.Reserved.WaitAsync(TimeSpan.FromSeconds(3));
            Check(pumps.DirectionsPresent, "premier échantillon de présence non observé");
            try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("perte KPH1 ignorée"); }
            catch (IOException) { }
            Check(!pumps.DirectionsPresent && cancellations == 1 && started == 2,
                "perte de présence non révoquée ou données libérées avant ACK");
            Reject<InvalidOperationException>(pumps.ReleaseAfterAck);
        }
        var lostEarly = Task.CompletedTask;
        await using (var pumps = new PreparedFramePumpsLab(Pump, Pump, lostEarly, CancellationToken.None))
        {
            try { await pumps.Completion.WaitAsync(TimeSpan.FromSeconds(3)); } catch (IOException) { }
            Reject<InvalidOperationException>(pumps.ReleaseAfterAck);
            Check(started == 2, "pompe ouverte après perte préalable");
        }
        Console.WriteLine("OK: KVL1 strict, capacité et ACK absents refusés, préparation et drainage des pompes simulés");
    }
}
