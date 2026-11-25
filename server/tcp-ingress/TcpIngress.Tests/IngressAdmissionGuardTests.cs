using System.Net;
using System.Net.Sockets;
using Kermaria.TcpIngress;

public static class IngressAdmissionGuardTests
{
    public static async Task RunAsync(CancellationToken cancellation)
    {
        // The fourth check occurs only when an outgoing PROXY header is used.
        for (var deniedCheck = 1; deniedCheck <= 4; deniedCheck++)
        {
            var check = 0;
            await ExerciseAsync(() => ++check != deniedCheck, deniedCheck == 4, async (client, backend) =>
            {
                if (await client.GetStream().ReadAsync(new byte[1], cancellation) != 0)
                    throw new InvalidOperationException("Denied admission did not close the client.");
                if (deniedCheck <= 2 && backend.Pending())
                    throw new InvalidOperationException("Denied admission reached the backend.");
                if (deniedCheck >= 3)
                {
                    using var accepted = await backend.AcceptTcpClientAsync(cancellation);
                    if (deniedCheck == 4)
                        await ProxyProtocolV2.ReadAsync(accepted.GetStream(), cancellation);
                    if (await accepted.GetStream().ReadAsync(new byte[1], cancellation) != 0)
                        throw new InvalidOperationException("Denied admission relayed payload to the backend.");
                }
                if (check != deniedCheck) throw new InvalidOperationException("Unexpected admission check count.");
            }, cancellation);
        }

        await ExerciseAsync(() => throw new InvalidOperationException("guard failure"), false, async (client, backend) =>
        {
            if (await client.GetStream().ReadAsync(new byte[1], cancellation) != 0 || backend.Pending())
                throw new InvalidOperationException("Guard exception did not reject the session.");
        }, cancellation);

        var allowed = true;
        var calls = 0;
        await ExerciseAsync(() => { calls++; return allowed; }, false, async (client, backend) =>
        {
            using var accepted = await backend.AcceptTcpClientAsync(cancellation);
            await client.GetStream().WriteAsync(new byte[] { 42 }, cancellation);
            var data = new byte[1];
            await accepted.GetStream().ReadExactlyAsync(data, cancellation);
            if (data[0] != 42) throw new InvalidOperationException("Accepted session did not relay bytes.");
            var checksAtRelay = calls;
            allowed = false;
            await accepted.GetStream().WriteAsync(new byte[] { 43 }, cancellation);
            await client.GetStream().ReadExactlyAsync(data, cancellation);
            if (data[0] != 43 || calls != checksAtRelay)
                throw new InvalidOperationException("An established relay rechecked admission.");
        }, cancellation);
        Console.WriteLine("PASS ingress admission guard checks, callback failure and established relay");
    }

    private static async Task ExerciseAsync(Func<bool> guard, bool proxy, Func<TcpClient, TcpListener, Task> exercise,
        CancellationToken cancellation)
    {
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        var ingress = new Ingress(new(new(IPAddress.Loopback, 0),
            [new("backend", (IPEndPoint)backend.LocalEndpoint, SendProxyProtocolV2: proxy)],
            2, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), AdmissionAllowed: guard),
            () => new("backend", [new("backend", true, DateTimeOffset.UtcNow)]));
        var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var run = ingress.RunAsync(endpoint => listening.SetResult(endpoint), stop.Token);
        try
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(await listening.Task.WaitAsync(cancellation), cancellation);
            await exercise(client, backend);
        }
        finally
        {
            stop.Cancel();
            await run.WaitAsync(cancellation);
        }
    }
}
