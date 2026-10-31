using System.IO;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kermaria.Client;

public record AdapterInfo(string Name, string State);
public record AgentSnapshot(string Mode, string VpnState, AdapterInfo[] Adapters);
public record Request(int Version, string Challenge, string Operation);
public static class Agent
{
    const string PipeName = "KermariaVpnLabReadOnlyV1";
    const int MaxLine = 16384;
    static void Audit(string result) => Console.Error.WriteLine(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, event_name = "inventory_read", result }));
    static async Task<string> ReadLineAsync(Stream stream, CancellationToken token)
    {
        var bytes = new List<byte>();
        var one = new byte[1];
        while (bytes.Count < MaxLine)
        {
            if (await stream.ReadAsync(one, token) == 0) throw new EndOfStreamException();
            if (one[0] == 10) return Encoding.UTF8.GetString(bytes.ToArray());
            bytes.Add(one[0]);
        }
        throw new InvalidDataException("Message too large");
    }
    static Task WriteLineAsync(Stream stream, string value, CancellationToken token) =>
        stream.WriteAsync(Encoding.UTF8.GetBytes(value + "\n"), token).AsTask();

    public static async Task RunAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            await using var pipe = new NamedPipeServerStream(PipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(stop);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            try
            {
                // One request per connection; a fresh cryptographic challenge binds it to this connection.
                var challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                await WriteLineAsync(pipe, challenge, deadline.Token);
                var request = JsonSerializer.Deserialize<Request>(await ReadLineAsync(pipe, deadline.Token));
                if (request is null || request.Version != 1 || request.Operation != "inventory" ||
                    request.Challenge != challenge) { Audit("denied"); continue; }
                var adapters = NetworkInterface.GetAllNetworkInterfaces()
                    .Select(n => new AdapterInfo(n.Name, n.OperationalStatus.ToString())).ToArray();
                var snapshot = new AgentSnapshot("LAB_ONLY", "disconnected", adapters);
                await WriteLineAsync(pipe, JsonSerializer.Serialize(snapshot), deadline.Token);
                Audit("allowed");
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or JsonException or NetworkInformationException)
            { Audit("failed"); }
        }
    }
    public static async Task<AgentSnapshot> ReadSnapshotAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        await using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await pipe.ConnectAsync(deadline.Token);
        var challenge = await ReadLineAsync(pipe, deadline.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Invalid challenge");
        await WriteLineAsync(pipe, JsonSerializer.Serialize(new Request(1, challenge, "inventory")), deadline.Token);
        var response = JsonSerializer.Deserialize<AgentSnapshot>(await ReadLineAsync(pipe, deadline.Token));
        if (response is null || response.Mode != "LAB_ONLY" || response.VpnState != "disconnected" || response.Adapters is null)
            throw new InvalidDataException("Invalid snapshot");
        return response;
    }
}
