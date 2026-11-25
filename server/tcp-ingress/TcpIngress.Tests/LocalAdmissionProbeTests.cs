using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.TcpIngress;

internal static class LocalAdmissionProbeTests
{
    internal static byte[] FixtureKey() => Encoding.ASCII.GetBytes(new string('a', 32));

    public static async Task RunAsync(CancellationToken stop)
    {
        const string digest = "abababababababababababababababababababababababababababababababab";
        var knownProof = LocalAdmissionProbe.ComputeProof(FixtureKey(), "KVP ingress request v1\0"u8,
            Enumerable.Repeat((byte)1, 32).ToArray(), "org-a"u8);
        Check(Convert.ToHexStringLower(knownProof) == "94ed78e5602ccd659742af69b50572b20ff7cbb822be7e81839dbd77ebb3b9ae");

        using var statusListener = new TcpListener(IPAddress.Loopback, 0);
        statusListener.Start();
        var endpoint = new IPEndPoint(IPAddress.Loopback, 45000);
        var source = new LocalAdmissionSource("a", ((IPEndPoint)statusListener.LocalEndpoint).Port, "org-a", 1, digest, FixtureKey);
        var probe = new LocalAdmissionProbe(source, new Backend("a", endpoint), TimeProvider.System, TimeSpan.FromSeconds(4));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var observation = new
        {
            version = 1, mode = "COMMERCIAL", organization = "org-a",
            observedAtUnix = now.ToString(CultureInfo.InvariantCulture),
            listenerBound = true, admissionLoopRunning = true, policyTimeValid = true, controlHealthy = true,
            policyExpiresAtUnix = (now + 20).ToString(CultureInfo.InvariantCulture), policyRevision = "1", policySha256 = digest,
            backendAddress = "127.0.0.1", backendPort = 45000
        };
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(observation);
        byte[]? oldProof = null;
        Check((await Observe(body, (nonce, json) =>
            oldProof = ResponseProof(nonce, json))) is { Ready: true, BackendId: "a", ValidUntil: not null });
        Check(await Observe(body, (_, _) => oldProof!) is null);
        Check(await Observe(body, (_, _) => new byte[32]) is null);
        Check(await Observe(JsonSerializer.SerializeToUtf8Bytes(observation with { policyRevision = "2" }), ResponseProof) is null);
        Check(await Observe(JsonSerializer.SerializeToUtf8Bytes(observation with { backendPort = 45001 }), ResponseProof) is null);
        Check(await Observe(JsonSerializer.SerializeToUtf8Bytes(observation with { admissionLoopRunning = false }), ResponseProof) is null);
        Check(await Observe(JsonSerializer.SerializeToUtf8Bytes(observation with { policyExpiresAtUnix = "1" }), ResponseProof) is null);
        Check(await Observe(JsonSerializer.SerializeToUtf8Bytes(observation with { observedAtUnix = "1" }), ResponseProof) is null);
        Check(await Observe(Encoding.UTF8.GetBytes("{\"version\":1,\"version\":1," + Encoding.UTF8.GetString(body)[1..]), ResponseProof) is null);
        Console.WriteLine("PASS local admission observation authenticated, expired or wrong backend/policy rejected");
        await RelayAsync(digest, stop);
        await DynamicRelayAsync(digest, stop);

        async Task<Readiness?> Observe(byte[] json, Func<byte[], byte[], byte[]> sign)
        {
            var fixture = ServeObservationAsync(statusListener, json, sign, stop);
            var observed = await probe.ReadAsync(stop);
            await fixture;
            return observed;
        }
    }

    private static async Task DynamicRelayAsync(string digest, CancellationToken stop)
    {
        using var first = new TcpListener(IPAddress.Loopback, 0);
        using var second = new TcpListener(IPAddress.Loopback, 0);
        using var firstStatus = new TcpListener(IPAddress.Loopback, 0);
        using var secondStatus = new TcpListener(IPAddress.Loopback, 0);
        foreach (var listener in new[] { first, second, firstStatus, secondStatus }) listener.Start();
        var firstEndpoint = (IPEndPoint)first.LocalEndpoint;
        var secondEndpoint = (IPEndPoint)second.LocalEndpoint;
        var sources = new LocalAdmissionSource[] {
            new("first", ((IPEndPoint)firstStatus.LocalEndpoint).Port, "org-a", 1, digest, FixtureKey),
            new("second", ((IPEndPoint)secondStatus.LocalEndpoint).Port, "org-a", 1, digest, FixtureKey)
        };
        string? desired = "first";
        int secondReady = 1;
        int blockReader = 0;
        using var releaseReader = new ManualResetEventSlim(false);
        var enteredReader = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = new AdmissionIngress(new(new(IPAddress.Loopback, 0),
            [new("first", firstEndpoint), new("second", secondEndpoint)], 8,
            TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(4)),
            sources, [], "first", TimeSpan.FromMilliseconds(40), TimeSpan.FromSeconds(1),
            readPreference: () =>
            {
                if (Volatile.Read(ref blockReader) == 1) { enteredReader.TrySetResult(); releaseReader.Wait(); }
                var value = Volatile.Read(ref desired);
                if (value == "corrupt") throw new InvalidDataException();
                return value;
            });
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var p1 = PublishAsync(firstStatus, firstEndpoint, digest, () => true, done.Token);
        var p2 = PublishAsync(secondStatus, secondEndpoint, digest, () => Volatile.Read(ref secondReady) == 1, done.Token);
        var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var relay = runtime.RunAsync(ep => listening.SetResult(ep), done.Token);
        try
        {
            var endpoint = await listening.Task.WaitAsync(stop);
            await WaitAsync(s => s.PreferredBackendId == "first" && s.Readiness.Count == 2);
            using var old = new TcpClient();
            await old.ConnectAsync(endpoint, stop);
            using var oldBackend = await first.AcceptTcpClientAsync(stop);
            await Exchange(old, oldBackend, 1);
            Volatile.Write(ref desired, "second");
            await WaitAsync(s => s.PreferredBackendId == "second");
            using var current = new TcpClient();
            await current.ConnectAsync(endpoint, stop);
            using var currentBackend = await second.AcceptTcpClientAsync(stop);
            await Exchange(current, currentBackend, 2);
            await Exchange(old, oldBackend, 3);
            Volatile.Write(ref secondReady, 0);
            await WaitAsync(s => s.PreferredBackendId == "second" && !s.Readiness.Any(r => r.BackendId == "second"));
            using var fallback = new TcpClient();
            await fallback.ConnectAsync(endpoint, stop);
            using var fallbackBackend = await first.AcceptTcpClientAsync(stop);
            await Exchange(fallback, fallbackBackend, 4);
            Volatile.Write(ref desired, null);
            await WaitAsync(s => s.PreferredBackendId == "");
            using var denied = new TcpClient();
            await denied.ConnectAsync(endpoint, stop);
            Check(await denied.GetStream().ReadAsync(new byte[1], stop) == 0);
            await Exchange(old, oldBackend, 5);
            Volatile.Write(ref desired, "corrupt");
            await Task.Delay(100, stop);
            Check(runtime.ReadSnapshot().PreferredBackendId == "");
            Volatile.Write(ref desired, "unknown");
            await WaitAsync(s => s.PreferredBackendId == "unknown");
            using var conflict = new TcpClient();
            await conflict.ConnectAsync(endpoint, stop);
            Check(await conflict.GetStream().ReadAsync(new byte[1], stop) == 0);
            Volatile.Write(ref desired, "first");
            await WaitAsync(s => s.PreferredBackendId == "first");
            Volatile.Write(ref blockReader, 1);
            await enteredReader.Task.WaitAsync(stop);
            await WaitAsync(s => s.PreferredBackendId == "");
            using var expired = new TcpClient();
            await expired.ConnectAsync(endpoint, stop);
            Check(await expired.GetStream().ReadAsync(new byte[1], stop) == 0);
            await Exchange(old, oldBackend, 6);
            Console.WriteLine("PASS dynamic preference changes new sockets only, respects authenticated readiness and denies missing state");
        }
        finally { releaseReader.Set(); done.Cancel(); await Task.WhenAll(relay, p1, p2); }

        async Task WaitAsync(Func<SelectionSnapshot, bool> condition)
        {
            while (!condition(runtime.ReadSnapshot())) await Task.Delay(20, stop);
        }
        async Task Exchange(TcpClient client, TcpClient backend, byte value)
        {
            await client.GetStream().WriteAsync(new byte[] { value }, stop);
            var data = new byte[1];
            await backend.GetStream().ReadExactlyAsync(data, stop);
            Check(data[0] == value);
            await backend.GetStream().WriteAsync(data, stop);
            await client.GetStream().ReadExactlyAsync(data, stop);
            Check(data[0] == value);
        }
    }

    private static async Task RelayAsync(string digest, CancellationToken stop)
    {
        using var primary = new TcpListener(IPAddress.Loopback, 0);
        using var secondary = new TcpListener(IPAddress.Loopback, 0);
        using var primaryStatus = new TcpListener(IPAddress.Loopback, 0);
        using var secondaryStatus = new TcpListener(IPAddress.Loopback, 0);
        foreach (var listener in new[] { primary, secondary, primaryStatus, secondaryStatus }) listener.Start();

        var primaryEndpoint = (IPEndPoint)primary.LocalEndpoint;
        var secondaryEndpoint = (IPEndPoint)secondary.LocalEndpoint;
        var sources = new LocalAdmissionSource[]
        {
            new("primary", ((IPEndPoint)primaryStatus.LocalEndpoint).Port, "org-a", 1, digest, FixtureKey),
            new("secondary", ((IPEndPoint)secondaryStatus.LocalEndpoint).Port, "org-a", 1, digest, FixtureKey)
        };
        var runtime = new AdmissionIngress(new(new(IPAddress.Loopback, 0),
            [new("primary", primaryEndpoint), new("secondary", secondaryEndpoint)], 8,
            TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(4)),
            sources, [], "primary", TimeSpan.FromMilliseconds(40), TimeSpan.FromSeconds(1));
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        int primaryEligible = 0;
        var primaryProbe = PublishAsync(primaryStatus, primaryEndpoint, digest,
            () => Volatile.Read(ref primaryEligible) == 1, done.Token);
        var secondaryProbe = PublishAsync(secondaryStatus, secondaryEndpoint, digest, () => true, done.Token);
        var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var relay = runtime.RunAsync(bound => listening.SetResult(bound), done.Token);
        try
        {
            var ingress = await listening.Task.WaitAsync(stop);
            await WaitForAsync("secondary");
            using var old = new TcpClient(AddressFamily.InterNetwork);
            await old.ConnectAsync(ingress, stop);
            using var oldBackend = await secondary.AcceptTcpClientAsync(stop);
            await ExchangeAsync(old, oldBackend, 22);

            Volatile.Write(ref primaryEligible, 1);
            await WaitForAsync("primary");
            using var next = new TcpClient(AddressFamily.InterNetwork);
            await next.ConnectAsync(ingress, stop);
            using var nextBackend = await primary.AcceptTcpClientAsync(stop);
            await ExchangeAsync(next, nextBackend, 31);
            await ExchangeAsync(old, oldBackend, 22);
            Console.WriteLine("PASS authenticated observations drive actual relay failover and failback, preserving the established relay");
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(relay, primaryProbe, secondaryProbe);
        }

        async Task WaitForAsync(string id)
        {
            while (!runtime.ReadSnapshot().Readiness.Any(observation => observation.BackendId == id))
                await Task.Delay(20, stop);
        }

        async Task ExchangeAsync(TcpClient client, TcpClient backend, byte message)
        {
            await client.GetStream().WriteAsync(new byte[] { message }, stop);
            var data = new byte[1];
            await backend.GetStream().ReadExactlyAsync(data, stop);
            Check(data[0] == message);
            await backend.GetStream().WriteAsync(data, stop);
            await client.GetStream().ReadExactlyAsync(data, stop);
            Check(data[0] == message);
        }

    }

    internal static async Task PublishAsync(TcpListener listener, IPEndPoint backend, string digest,
        Func<bool> eligible, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var body = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    version = 1, mode = "COMMERCIAL", organization = "org-a",
                    observedAtUnix = now.ToString(CultureInfo.InvariantCulture),
                    listenerBound = true, admissionLoopRunning = eligible(), policyTimeValid = true, controlHealthy = true,
                    policyExpiresAtUnix = (now + 20).ToString(CultureInfo.InvariantCulture),
                    policyRevision = "1", policySha256 = digest,
                    backendAddress = backend.Address.ToString(), backendPort = backend.Port
                });
                await ServeObservationAsync(listener, body, ResponseProof, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (IOException) when (stop.IsCancellationRequested) { }
    }

    public static async Task VerifyRustAsync(string[] args)
    {
        if (args.Length != 6) throw new ArgumentException("Local observation test arguments missing.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var key = await Console.In.ReadLineAsync(timeout.Token) ?? throw new InvalidDataException("Test key missing.");
        var source = new LocalAdmissionSource("running", int.Parse(args[1], CultureInfo.InvariantCulture),
            "org-a", ulong.Parse(args[4], CultureInfo.InvariantCulture), args[5], () => Encoding.ASCII.GetBytes(key));
        var backend = new Backend("running", new IPEndPoint(IPAddress.Parse(args[2]), int.Parse(args[3], CultureInfo.InvariantCulture)));
        var probe = new LocalAdmissionProbe(source, backend, TimeProvider.System, TimeSpan.FromSeconds(10));
        Check((await probe.ReadAsync(timeout.Token)) is { Ready: true });
        probe = new LocalAdmissionProbe(source with { ReadToken = FixtureKey }, backend, TimeProvider.System, TimeSpan.FromSeconds(10));
        Check(await probe.ReadAsync(timeout.Token) is null);
        Console.WriteLine("PASS .NET receives a live Rust engine observation with the dedicated key");
    }

    private static byte[] ResponseProof(byte[] nonce, byte[] json) =>
        LocalAdmissionProbe.ComputeProof(FixtureKey(), "KVP ingress response v1\0"u8, nonce, json);

    private static async Task ServeObservationAsync(TcpListener listener, byte[] body,
        Func<byte[], byte[], byte[]> sign, CancellationToken stop)
    {
        using var client = await listener.AcceptTcpClientAsync(stop);
        await using var stream = client.GetStream();
        using var input = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        Check(await input.ReadLineAsync(stop) == "GET /internal/v1/ingress-observation?organization=org-a HTTP/1.1");
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while (await input.ReadLineAsync(stop) is { Length: > 0 } line)
        {
            var colon = line.IndexOf(':');
            headers.Add(line[..colon], line[(colon + 1)..].Trim());
        }
        Check(!headers.ContainsKey("Authorization"));
        var nonce = Convert.FromHexString(headers["x-kvp-ingress-nonce"]);
        Check(Convert.ToHexString(LocalAdmissionProbe.ComputeProof(FixtureKey(),
            "KVP ingress request v1\0"u8, nonce, "org-a"u8)) == headers["x-kvp-ingress-proof"]);
        var proof = Convert.ToHexString(sign(nonce, body));
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\nx-kvp-ingress-proof: {proof}\r\n\r\n"), stop);
        await stream.WriteAsync(body, stop);
    }

    private static void Check(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Admission observation test failed.");
    }
}
