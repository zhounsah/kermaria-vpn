using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.TcpIngress;

internal static class VipIngressSupervisorTests
{
    internal static async Task RunAsync(string root, CancellationToken stop)
    {
        string directory = Path.Combine(Path.GetFullPath(root), "vip-relay-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(directory);
        var scope = new IngressVipAdmissionScope(directory, "relay-fixture", 1, "a", new string('c', 64));
        Guid? ReadActivation() => IngressVipAdmission.ReadActivation(scope, machineOwned: false);
        using (IngressVipAdmission.Publish(scope, machineOwned: false)) { }
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        var target = new Backend("fixture", (IPEndPoint)backend.LocalEndpoint);
        var listeners = Channel.CreateUnbounded<IPEndPoint>();
        using var done = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var echo = EchoAsync(backend, done.Token);
        var supervisor = VipIngressSupervisor.RunAsync(ReadActivation, (activation, lifetime) =>
        {
            var options = new IngressOptions(new(IPAddress.Loopback, 0), [target], 4, TimeSpan.FromSeconds(2),
                Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(10), AdmissionAllowed: () => ReadActivation() == activation);
            var relay = new Ingress(options, () => new("fixture", [new("fixture", true, DateTimeOffset.UtcNow)]));
            return relay.RunAsync(listening => listeners.Writer.TryWrite(listening), lifetime);
        }, done.Token);
        try
        {
            await Task.Delay(330, stop);
            Check(!listeners.Reader.TryRead(out _), "standby with a stale artifact is not listening");

            Guid? firstActivation;
            using var client = new TcpClient();
            using (IngressVipAdmission.Publish(scope, machineOwned: false))
            {
                firstActivation = ReadActivation();
                await client.ConnectAsync(await listeners.Reader.ReadAsync(stop), stop);
                await RoundTripAsync(client, 41, stop);
            }
            using var closed = CancellationTokenSource.CreateLinkedTokenSource(stop);
            closed.CancelAfter(TimeSpan.FromSeconds(4));
            try
            {
                Check(await client.GetStream().ReadAsync(new byte[1], closed.Token) == 0,
                    "revocation closes sessions for this activation");
            }
            catch (IOException) { /* Socket reset also confirms the session ended. */ }

            using (IngressVipAdmission.Publish(scope, machineOwned: false))
            {
                Check(ReadActivation() is { } current && current != firstActivation, "fresh lease uses a different activation");
                using var successor = new TcpClient();
                await successor.ConnectAsync(await listeners.Reader.ReadAsync(stop), stop);
                await RoundTripAsync(successor, 42, stop);
            }
            Console.WriteLine("PASS Windows gate keeps the relay dormant, forwards TCP under the live activation, closes it on revocation and rebinds for a fresh activation");
        }
        finally
        {
            done.Cancel();
            await Task.WhenAll(supervisor, echo);
        }
    }

    private static async Task RoundTripAsync(TcpClient client, byte value, CancellationToken stop)
    {
        var stream = client.GetStream();
        await stream.WriteAsync(new[] { value }, stop);
        byte[] returned = new byte[1];
        await stream.ReadExactlyAsync(returned, stop);
        Check(returned[0] == value, "the authorized relay forwards real bytes");
    }

    private static async Task EchoAsync(TcpListener listener, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(stop);
                var stream = client.GetStream();
                byte[] value = new byte[1];
                int count;
                while ((count = await stream.ReadAsync(value, stop)) != 0)
                    await stream.WriteAsync(value.AsMemory(0, count), stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
