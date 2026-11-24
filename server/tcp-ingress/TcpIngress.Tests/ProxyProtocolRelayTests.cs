using System.Net;
using System.Net.Sockets;
using Kermaria.TcpIngress;

internal static class ProxyProtocolRelayTests
{
    internal static async Task RunAsync(CancellationToken cancellation)
    {
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        using var unused = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        unused.Start();
        var asserted = new ProxyProtocolV2Endpoints(
            new(IPAddress.Parse("192.0.2.20"), 50123),
            new(IPAddress.Parse("192.0.2.30"), 443));

        async Task WithRelay(ProxyProtocolIngress? proxy, Func<TcpClient, Task> exercise)
        {
            var ingress = new Ingress(new(new(IPAddress.Loopback, 0),
                [
                    new("active", (IPEndPoint)backend.LocalEndpoint, SendProxyProtocolV2: true),
                    new("unused", (IPEndPoint)unused.LocalEndpoint)
                ], 2, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(4),
                ProxyProtocolV2: proxy),
                () => new("active", [new("active", true, DateTimeOffset.UtcNow)]));
            var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            var run = ingress.RunAsync(endpoint => listening.SetResult(endpoint), stop.Token);
            try
            {
                using var client = new TcpClient(AddressFamily.InterNetwork);
                await client.ConnectAsync(await listening.Task.WaitAsync(cancellation), cancellation);
                await exercise(client);
            }
            finally
            {
                stop.Cancel();
                await run.WaitAsync(cancellation);
            }
        }

        async Task CheckBackend(ProxyProtocolV2Endpoints expected)
        {
            using var accepted = await backend.AcceptTcpClientAsync(cancellation);
            var stream = accepted.GetStream();
            var actual = await ProxyProtocolV2.ReadAsync(stream, cancellation);
            byte[] payload = new byte[3];
            await stream.ReadExactlyAsync(payload, cancellation);
            if (actual != expected || !payload.AsSpan().SequenceEqual("VPN"u8))
                throw new InvalidOperationException("The relay changed the PROXY endpoints or payload.");
        }

        var required = new ProxyProtocolIngress([IPAddress.Loopback], TimeSpan.FromMilliseconds(500));
        await WithRelay(required, async client =>
        {
            var stream = client.GetStream();
            await ProxyProtocolV2.WriteAsync(stream, asserted, cancellation);
            await stream.WriteAsync("VPN"u8.ToArray(), cancellation);
            await CheckBackend(asserted);
        });
        await WithRelay(null, async client =>
        {
            await client.GetStream().WriteAsync("VPN"u8.ToArray(), cancellation);
            await CheckBackend(new((IPEndPoint)client.Client.LocalEndPoint!, (IPEndPoint)client.Client.RemoteEndPoint!));
        });
        await WithRelay(required with { TrustedSources = [IPAddress.Parse("192.0.2.40")] }, async client =>
        {
            if (await client.GetStream().ReadAsync(new byte[1], cancellation) != 0 || backend.Pending())
                throw new InvalidOperationException("A peer outside the configured proxy sources reached the backend.");
        });
        await WithRelay(required, async client =>
        {
            if (await client.GetStream().ReadAsync(new byte[1], cancellation) != 0 || backend.Pending())
                throw new InvalidOperationException("A connection without a required header reached the backend.");
        });
        Console.WriteLine("PASS trusted PROXY v2 relay, direct socket metadata, source filtering and required header timeout");
    }
}
