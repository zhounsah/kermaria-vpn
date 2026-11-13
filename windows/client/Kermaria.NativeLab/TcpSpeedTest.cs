using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

internal sealed record SpeedTestOptions(int Seconds = 15, int Repetitions = 3, int WarmupSeconds = 2);

internal static class TcpSpeedTest
{
    const int Maximum = 262144;
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    [StructLayout(LayoutKind.Sequential)] struct FileTime { public uint Low, High; public ulong Value => ((ulong)High << 32) | Low; }
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);
    static (ulong Idle, ulong Total) Cpu()
    {
        if (!GetSystemTimes(out var idle, out var kernel, out var user)) throw new System.ComponentModel.Win32Exception();
        return (idle.Value, kernel.Value + user.Value);
    }
    static async Task WriteJson(NetworkStream stream, object value, CancellationToken token)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(value, Json), header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, body.Length);
        await stream.WriteAsync(header, token); await stream.WriteAsync(body, token);
    }
    static async Task<JsonDocument> ReadJson(NetworkStream stream, CancellationToken token)
    {
        byte[] header = new byte[4]; await stream.ReadExactlyAsync(header, token);
        int size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size is < 1 or > 4096) throw new InvalidDataException("Réponse de mesure invalide");
        byte[] body = new byte[size]; await stream.ReadExactlyAsync(body, token);
        return JsonDocument.Parse(body);
    }
    static async Task<TcpClient> Connect(string local, string peer, CancellationToken token)
    {
        long start = Stopwatch.GetTimestamp();
        while (true)
        {
            var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true, SendBufferSize = 1048576, ReceiveBufferSize = 1048576 };
            client.Client.Bind(new IPEndPoint(IPAddress.Parse(local), 0));
            try { await client.ConnectAsync(IPAddress.Parse(peer), 5201, token); return client; }
            catch (SocketException) when (Stopwatch.GetElapsedTime(start) < TimeSpan.FromSeconds(5)) { client.Dispose(); await Task.Delay(200, token); }
            catch { client.Dispose(); throw; }
        }
    }
    internal static async Task RunAsync(string protocol, string local, string peer, SpeedTestOptions options,
        Action<object> record, CancellationToken stop)
    {
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up &&
            n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == local)).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Interface de mesure ambiguë");
        int index = matches[0].GetIPProperties().GetIPv4Properties()!.Index;
        var latency = new List<long>();
        using (var ping = new Ping())
            for (int i = 0; i < 10; i++)
            {
                var reply = await ping.SendPingAsync(IPAddress.Parse(peer), TimeSpan.FromSeconds(1), new byte[32], new PingOptions(), stop);
                if (reply.Status != IPStatus.Success) throw new IOException("Sonde de latence échouée");
                latency.Add(reply.RoundtripTime);
            }
        record(new { stage = "speed_latency", protocol, localAddress = local, serverAddress = peer, interfaceIndex = index,
            samples = latency.Count, minMs = latency.Min(), meanMs = latency.Average(), maxMs = latency.Max(), logicalProcessors = Environment.ProcessorCount });
        foreach (string direction in new[] { "upload", "download" })
        {
            await Measure(protocol, local, peer, index, direction, 0, options.WarmupSeconds, true, record, stop);
            for (int run = 1; run <= options.Repetitions; run++)
                await Measure(protocol, local, peer, index, direction, run, options.Seconds, false, record, stop);
        }
    }
    static async Task Measure(string protocol, string local, string peer, int index, string direction, int run,
        int seconds, bool warmup, Action<object> record, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(seconds + 30));
        var token = deadline.Token;
        using var client = await Connect(local, peer, token);
        using var stream = client.GetStream();
        string id = Guid.NewGuid().ToString();
        await WriteJson(stream, new { magic = "KVPN_SPEED_V1", testId = id, direction, seconds, warmup, run }, token);
        using (var ready = await ReadJson(stream, token))
            if (!ready.RootElement.GetProperty("ready").GetBoolean() || ready.RootElement.GetProperty("testId").GetString() != id)
                throw new InvalidDataException("Contrôle de mesure non corrélé");
        byte[] buffer = new byte[Maximum + 4]; BinaryPrimitives.WriteInt32BigEndian(buffer, Maximum);
        RandomNumberGenerator.Fill(buffer.AsSpan(4));
        long count = 0, frames = 0;
        var cpuBefore = Cpu();
        var process = Process.GetCurrentProcess(); TimeSpan appBefore = process.TotalProcessorTime;
        long start = Stopwatch.GetTimestamp();
        if (direction == "upload")
        {
            while (Stopwatch.GetElapsedTime(start).TotalSeconds < seconds)
            {
                await stream.WriteAsync(buffer, token); count += Maximum; frames++;
            }
            await stream.WriteAsync(new byte[4], token);
        }
        else
        {
            byte[] header = new byte[4];
            while (true)
            {
                await stream.ReadExactlyAsync(header, token);
                int length = BinaryPrimitives.ReadInt32BigEndian(header);
                if (length == 0) break;
                if (length is < 1 or > Maximum) throw new InvalidDataException("Trame de débit invalide");
                await stream.ReadExactlyAsync(buffer.AsMemory(0, length), token); count += length; frames++;
            }
        }
        double elapsed = Stopwatch.GetElapsedTime(start).TotalSeconds;
        var cpuAfter = Cpu(); process.Refresh();
        double appSeconds = (process.TotalProcessorTime - appBefore).TotalSeconds;
        using var report = await ReadJson(stream, token);
        var result = report.RootElement;
        if (result.GetProperty("testId").GetString() != id || result.GetProperty("protocol").GetString() != protocol ||
            result.GetProperty("bytes").GetInt64() != count || result.GetProperty("frames").GetInt64() != frames)
            throw new InvalidDataException("Comptabilité du débit non concordante");
        double serverSeconds = result.GetProperty("seconds").GetDouble();
        double receiverSeconds = direction == "upload" ? serverSeconds : elapsed;
        if (count <= 0 || receiverSeconds < seconds * 0.9 || receiverSeconds > seconds + 20)
            throw new InvalidDataException("Durée de mesure hors bornes");
        await WriteJson(stream, new { testId = id, receivedBytes = count, receivedSeconds = receiverSeconds }, token);
        using (var confirmed = await ReadJson(stream, token))
            if (!confirmed.RootElement.GetProperty("confirmed").GetBoolean() || confirmed.RootElement.GetProperty("testId").GetString() != id)
                throw new InvalidDataException("Confirmation de comptabilité absente");
        ulong total = cpuAfter.Total - cpuBefore.Total, idle = cpuAfter.Idle - cpuBefore.Idle;
        record(new { stage = "speed_result", protocol, direction, run, warmup, testId = id,
            bytes = count, frames, receiverSeconds, clientSeconds = elapsed, serverSeconds,
            receiverMbitPerSecond = count * 8 / receiverSeconds / 1000000,
            clientVmCpuPercent = total > 0 ? 100.0 * (total - Math.Min(idle, total)) / total : 0,
            clientProcessCpuPercent = 100 * appSeconds / elapsed / Environment.ProcessorCount,
            localAddress = local, serverAddress = peer, interfaceIndex = index, accountingConfirmed = true });
    }
}
