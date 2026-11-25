using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class IngressRuntimeProtocolTests
{
    internal static async Task RunAsync()
    {
        int checks = 0;
        void Check(bool value) { if (!value) throw new Exception("Invalid ingress observation contract."); checks++; }
        void Reject(Action action)
        {
            try { action(); }
            catch (Exception error) when (error is InvalidDataException or JsonException) { checks++; return; }
            throw new Exception("An invalid ingress observation was accepted.");
        }
        async Task RejectAsync(Func<Task> action)
        {
            try { await action(); }
            catch (IOException) { checks++; return; }
            catch (InvalidDataException) { checks++; return; }
            throw new Exception("An invalid ingress observation frame was accepted.");
        }

        string digest = new('a', 64);
        string[] ids = ["fixture-a", "fixture-b"];
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var status = new IngressRuntimeStatus(IngressRuntimeProtocol.Schema, digest, now, true, true, ids[1], 2,
            [new(ids[0], false, 1, null), new(ids[1], true, 2, 50)]);
        Check(IngressRuntimeProtocol.PipeName(digest.ToUpperInvariant(), Environment.ProcessId) ==
            IngressRuntimeProtocol.PipeName(digest, Environment.ProcessId));
        Check(IngressRuntimeProtocol.PipeName(digest, 10) != IngressRuntimeProtocol.PipeName(digest, 11));
        Reject(() => IngressRuntimeProtocol.PipeName("missing", 10));
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        string name = "KermariaVpnIngressRuntime-test-" + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var listen = ServerAsync();
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(wait.Token);
        await IngressRuntimeProtocol.WriteRequestAsync(client, wait.Token);
        var data = await IngressRuntimeProtocol.ReadFrameAsync(client, wait.Token)
            ?? throw new Exception("The runtime response was unexpectedly empty.");
        await listen;
        var observed = IngressRuntimeProtocol.Parse(data, digest.ToUpperInvariant(), ids, now);
        Check(observed.PreferenceRevision == 2 && observed.Backends[0].ActiveRelays == 1 && observed.Backends[1].Ready);
        Check(observed.ObservedAtUtc == now && observed.ListenerBound && observed.SelectionReady);

        Reject(() => IngressRuntimeProtocol.Parse(data, new string('b', 64), ids, now));
        Reject(() => IngressRuntimeProtocol.Parse(data, digest, [ids[1], ids[0]], now));
        Reject(() => IngressRuntimeProtocol.Parse(data, digest, [ids[0]], now));
        Reject(() => IngressRuntimeProtocol.Parse(data, digest, ids, now.AddSeconds(6)));
        Reject(() => IngressRuntimeProtocol.Parse(data, digest, ids, now.AddMilliseconds(-1)));
        string json = Encoding.UTF8.GetString(data);
        foreach (string invalid in new[]
        {
            json.Replace("\"listenerBound\":true", "\"listenerBound\":false"),
            json.Replace("\"preferenceRevision\":2", "\"preferenceRevision\":0"),
            json.Replace("\"observationAgeMs\":50", "\"observationAgeMs\":null"),
            json.Replace("\"activeRelays\":1", "\"activeRelays\":10000"),
            json.Replace("\"activeRelays\":2", "\"activeRelays\":-1"),
            json[..^1] + ",\"selectionReady\":true}", json[..^1] + ",\"unexpected\":true}"
        })
            Reject(() => IngressRuntimeProtocol.Parse(Encoding.UTF8.GetBytes(invalid), digest, ids, now));

        using var noObservation = new MemoryStream();
        await IngressRuntimeProtocol.WriteFrameAsync(noObservation, null, wait.Token);
        noObservation.Position = 0;
        Check(await IngressRuntimeProtocol.ReadFrameAsync(noObservation, wait.Token) is null);
        using var unknown = new MemoryStream("KVPIRUN0"u8.ToArray());
        await RejectAsync(() => IngressRuntimeProtocol.ReadRequestAsync(unknown, wait.Token));
        var excessive = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(excessive, 16385);
        await RejectAsync(() => IngressRuntimeProtocol.ReadFrameAsync(new MemoryStream(excessive), wait.Token));
        await RejectAsync(() => IngressRuntimeProtocol.ReadFrameAsync(new MemoryStream([0, 0, 0, 1]), wait.Token));
        Console.WriteLine($"PASS {checks} ingress runtime pipe and observation checks.");

        async Task ServerAsync()
        {
            await server.WaitForConnectionAsync(wait.Token);
            await IngressRuntimeProtocol.ReadRequestAsync(server, wait.Token);
            await IngressRuntimeProtocol.WriteFrameAsync(server, status, wait.Token);
        }
    }
}
