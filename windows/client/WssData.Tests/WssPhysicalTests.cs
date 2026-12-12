using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using Kermaria.Agent;

// Real sockets, plain HTTP harness for the exact ConnectCallback only.
// This does not exercise TLS, WSS upgrade, certificate policy or KVP3.
internal static class WssPhysicalTests
{
    static TcpListener Listen() { var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start(); return listener; }
    static IPEndPoint Ep(TcpListener listener) => (IPEndPoint)listener.LocalEndpoint;
    static async Task<string> Headers(Stream stream)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < 8192)
        {
            if (await stream.ReadAsync(one, timeout.Token) != 1) throw new IOException("HTTP EOF");
            bytes.Add(one[0]);
            if (bytes.Count >= 4 && bytes.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new InvalidDataException("headers unbounded");
    }
    static HttpClient Client(Uri uri, IPEndPoint target, HttpConnectProxy? proxy, CancellationToken connectionStop = default) => new(new SocketsHttpHandler
    {
        UseProxy = false, AllowAutoRedirect = false,
        ConnectCallback = WssDataTransport.PhysicalCallback(uri, new IPEndPoint(IPAddress.Loopback, 0), target, proxy, connectionStop)
    }) { Timeout = TimeSpan.FromSeconds(8) };
    static Uri Wss(IPEndPoint target) => new($"wss://unresolvable.invalid:{target.Port}{WssDataTransport.DataPath}");
    static string Http(Uri wss) => $"http://{wss.IdnHost}:{wss.Port}{wss.AbsolutePath}";
    internal static async Task Run()
    {
        await Success(false);
        await Success(true);
        await Denied(403);
        await Denied(407);
        await AuthorityMismatch();
        await PortMismatch();
        await CancelPendingProxy();
        Console.WriteLine("PASS: actual physical callback sockets: exact local bind, profile IP/port, CONNECT target, 403/407, cancellation and authority guard; no DNS and no TLS claim");
    }
    static async Task Success(bool throughProxy)
    {
        using var origin = Listen(); using var proxyListener = Listen();
        var target = Ep(origin); var uri = Wss(target);
        var serving = Task.Run(async () =>
        {
            using var peer = await origin.AcceptTcpClientAsync();
            if (!((IPEndPoint)peer.Client.RemoteEndPoint!).Address.Equals(IPAddress.Loopback)) throw new Exception("source bind");
            var headers = await Headers(peer.GetStream());
            if (!headers.Contains($"Host: {uri.IdnHost}:{uri.Port}\r\n")) throw new Exception("HTTP host changed to IP");
            await peer.GetStream().WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"u8.ToArray());
        });
        var forwarding = throughProxy ? Task.Run(async () =>
        {
            using var peer = await proxyListener.AcceptTcpClientAsync();
            var request = await Headers(peer.GetStream());
            if (request != $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n") throw new Exception("CONNECT target");
            using var upstream = new TcpClient(); await upstream.ConnectAsync(target);
            await peer.GetStream().WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray());
            var send = peer.GetStream().CopyToAsync(upstream.GetStream());
            var receive = upstream.GetStream().CopyToAsync(peer.GetStream());
            await receive;
            peer.Close(); upstream.Close();
            try { await send; } catch (Exception error) when (error is IOException or ObjectDisposedException) { }
        }) : Task.CompletedTask;
        using var client = Client(uri, target, throughProxy ? new HttpConnectProxy(Ep(proxyListener)) : null);
        if (await client.GetStringAsync(Http(uri)) != "OK") throw new Exception("HTTP echo");
        await Task.WhenAll(serving, forwarding).WaitAsync(TimeSpan.FromSeconds(5));
    }
    static bool Has<T>(Exception error) where T : Exception => error is T || error.InnerException is not null && Has<T>(error.InnerException);
    static async Task Denied(int status)
    {
        using var origin = Listen(); using var proxy = Listen();
        var target = Ep(origin); var uri = Wss(target);
        var serving = Task.Run(async () =>
        {
            using var peer = await proxy.AcceptTcpClientAsync();
            await Headers(peer.GetStream());
            await peer.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Denied\r\n\r\n"));
        });
        using var client = Client(uri, target, new(Ep(proxy)));
        try { await client.GetStringAsync(Http(uri)); throw new Exception("proxy rejection ignored"); }
        catch (HttpRequestException error) when (Has<AuthenticationException>(error)) { }
        await serving;
        if (origin.Pending() || proxy.Pending()) throw new Exception("direct fallback or unexpected retry");
    }
    static async Task AuthorityMismatch()
    {
        using var origin = Listen(); var target = Ep(origin); var uri = Wss(target);
        using var client = Client(uri, target, null);
        try { await client.GetStringAsync($"http://different.invalid:{target.Port}/"); throw new Exception("authority accepted"); }
        catch (HttpRequestException error) when (Has<AuthenticationException>(error)) { }
        if (origin.Pending()) throw new Exception("socket opened before authority check");
    }
    static async Task PortMismatch()
    {
        using var origin = Listen(); var target = Ep(origin); var uri = Wss(target);
        using var client = Client(uri, new IPEndPoint(target.Address, target.Port == 65535 ? 65534 : target.Port + 1), null);
        try { await client.GetStringAsync(Http(uri)); throw new Exception("port accepted"); }
        catch (HttpRequestException error) when (Has<AuthenticationException>(error)) { }
        if (origin.Pending()) throw new Exception("socket opened before port check");
    }
    static async Task CancelPendingProxy()
    {
        using var origin = Listen(); using var proxy = Listen();
        var target = Ep(origin); var uri = Wss(target);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serving = Task.Run(async () =>
        {
            using var peer = await proxy.AcceptTcpClientAsync();
            await Headers(peer.GetStream()); entered.SetResult();
            var one = new byte[1];
            try { if (await peer.GetStream().ReadAsync(one).AsTask().WaitAsync(TimeSpan.FromSeconds(2)) != 0) throw new Exception("unexpected payload"); }
            catch (IOException) { }
        });
        using var cancellation = new CancellationTokenSource();
        using var client = Client(uri, target, new(Ep(proxy)), cancellation.Token);
        var pending = client.GetStringAsync(Http(uri), cancellation.Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5)); cancellation.Cancel();
        try { await pending; throw new Exception("cancellation ignored"); } catch (OperationCanceledException) { }
        await serving;
        if (origin.Pending()) throw new Exception("direct fallback on cancellation");
    }
}
