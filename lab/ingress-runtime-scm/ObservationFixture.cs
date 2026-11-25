using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

// Synthetic loopback-only peers for the lab runner; this is not an engine observation.
internal sealed class ObservationFixture : IAsyncDisposable
{
    private readonly TcpListener status;
    private readonly TcpListener backend;
    private readonly CancellationTokenSource stop = new();
    private readonly byte[] key;
    private readonly string organization;
    private readonly ulong revision;
    private readonly string digest;
    private readonly Task statusLoop;
    private readonly Task echoLoop;
    private readonly object gate = new();
    private readonly HashSet<Task> clients = new();
    private int eligible = 1;

    // Ports may be zero to request ephemeral ports. The caller owns its input key.
    internal ObservationFixture(string organization, ulong policyRevision, string policySha256,
        byte[] observationKey, int statusPort = 0, int backendPort = 0)
    {
        if (string.IsNullOrEmpty(organization) || organization.Length > 64 ||
            !AllIdChars(organization) || policyRevision == 0 ||
            policySha256 is not { Length: 64 } || !AllHex(policySha256) ||
            observationKey is not { Length: >= 32 and <= 256 } || !AllKeyChars(observationKey) ||
            statusPort is < 0 or > 65535 || backendPort is < 0 or > 65535)
            throw new ArgumentException("Invalid synthetic observation fixture configuration.");
        this.organization = organization;
        revision = policyRevision;
        digest = policySha256;
        key = (byte[])observationKey.Clone();
        status = new TcpListener(IPAddress.Loopback, statusPort);
        backend = new TcpListener(IPAddress.Loopback, backendPort);
        try { backend.Start(); status.Start(); }
        catch { backend.Stop(); status.Stop(); CryptographicOperations.ZeroMemory(key); throw; }
        statusLoop = AcceptAsync(status, ServeStatusAsync, stop.Token);
        echoLoop = AcceptAsync(backend, EchoAsync, stop.Token);
    }

    internal int StatusPort => ((IPEndPoint)status.LocalEndpoint).Port;
    internal IPEndPoint BackendEndpoint => (IPEndPoint)backend.LocalEndpoint;
    internal bool Eligible { get => Volatile.Read(ref eligible) != 0; set => Volatile.Write(ref eligible, value ? 1 : 0); }

    private async Task AcceptAsync(TcpListener listener, Func<TcpClient, CancellationToken, Task> serve, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                var task = HandleAsync(client, serve, ct);
                lock (gate) clients.Add(task);
                _ = task.ContinueWith(t => { lock (gate) clients.Remove(t); },
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException) when (ct.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (ct.IsCancellationRequested) { }
    }

    private static async Task HandleAsync(TcpClient client, Func<TcpClient, CancellationToken, Task> serve, CancellationToken ct)
    {
        using (client)
        {
            try { await serve(client, ct).ConfigureAwait(false); }
            catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or FormatException) { }
        }
    }

    private async Task ServeStatusAsync(TcpClient client, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        var token = timeout.Token;
        var stream = client.GetStream();
        // Bound the request before parsing, including headers from malformed clients.
        var request = new byte[8192];
        int length = 0;
        while (length < request.Length)
        {
            int n = await stream.ReadAsync(request.AsMemory(length, 1), token).ConfigureAwait(false);
            if (n == 0) return;
            length += n;
            if (length >= 4 && request[length - 4] == 13 && request[length - 3] == 10 &&
                request[length - 2] == 13 && request[length - 1] == 10) break;
        }
        if (length < 4 || request[length - 4] != 13 || request[length - 3] != 10 ||
            request[length - 2] != 13 || request[length - 1] != 10) return;
        var lines = Encoding.ASCII.GetString(request, 0, length).Split("\r\n", StringSplitOptions.None);
        if (lines[0] != $"GET /internal/v1/ingress-observation?organization={organization} HTTP/1.1") return;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length && lines[i].Length != 0; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0 || !headers.TryAdd(lines[i][..colon], lines[i][(colon + 1)..].Trim())) return;
        }
        if (headers.ContainsKey("Authorization") || !headers.TryGetValue("x-kvp-ingress-nonce", out var nonceText) ||
            !headers.TryGetValue("x-kvp-ingress-proof", out var proofText) ||
            nonceText.Length != 64 || proofText.Length != 64) return;
        var nonce = Convert.FromHexString(nonceText);
        var supplied = Convert.FromHexString(proofText);
        var expected = Proof(key, "KVP ingress request v1\0"u8, nonce, Encoding.ASCII.GetBytes(organization));
        if (!CryptographicOperations.FixedTimeEquals(supplied, expected)) return;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var endpoint = BackendEndpoint;
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1, mode = "COMMERCIAL", organization,
            observedAtUnix = now.ToString(CultureInfo.InvariantCulture),
            listenerBound = true, admissionLoopRunning = Eligible, policyTimeValid = true, controlHealthy = true,
            policyExpiresAtUnix = (now + 20).ToString(CultureInfo.InvariantCulture),
            policyRevision = revision.ToString(CultureInfo.InvariantCulture), policySha256 = digest,
            backendAddress = endpoint.Address.ToString(), backendPort = endpoint.Port
        });
        var responseProof = Convert.ToHexString(Proof(key, "KVP ingress response v1\0"u8, nonce, body));
        var response = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\nx-kvp-ingress-proof: {responseProof}\r\n\r\n");
        await stream.WriteAsync(response, token).ConfigureAwait(false);
        await stream.WriteAsync(body, token).ConfigureAwait(false);
    }

    private static async Task EchoAsync(TcpClient client, CancellationToken ct)
    {
        var stream = client.GetStream();
        var buffer = new byte[8192];
        int count;
        while ((count = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) != 0)
            await stream.WriteAsync(buffer.AsMemory(0, count), ct).ConfigureAwait(false);
    }

    private static byte[] Proof(byte[] secret, ReadOnlySpan<byte> domain, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> payload)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, secret);
        mac.AppendData(domain); mac.AppendData(nonce); mac.AppendData(payload);
        return mac.GetHashAndReset();
    }

    private static bool AllIdChars(string value) { foreach (char c in value) if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_') return false; return true; }
    private static bool AllHex(string value) { foreach (char c in value) if (!Uri.IsHexDigit(c)) return false; return true; }
    private static bool AllKeyChars(byte[] value) { foreach (byte b in value) if (!char.IsAsciiLetterOrDigit((char)b)) return false; return true; }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        status.Stop(); backend.Stop();
        await Task.WhenAll(statusLoop, echoLoop).ConfigureAwait(false);
        Task[] pending;
        lock (gate) { pending = new Task[clients.Count]; clients.CopyTo(pending); }
        await Task.WhenAll(pending).ConfigureAwait(false);
        CryptographicOperations.ZeroMemory(key);
        stop.Dispose();
    }
}
