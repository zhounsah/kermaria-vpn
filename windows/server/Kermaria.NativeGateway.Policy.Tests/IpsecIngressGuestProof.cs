using System.Net;
using System.Net.Sockets;
using Kermaria.NativeGateway.Policy;

internal static class IpsecIngressGuestProof
{
    internal static async Task Run()
    {
        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        sender.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int senderPort = ((IPEndPoint)sender.LocalEndPoint!).Port;
        await ExchangePlaintextAsync(sender, 0);

        ushort guardedPort;
        WfpFilterReceipt[] receipts;
        using (var ingress = WindowsWfpBackend.OpenLoopbackIpsecIngressProbe((ushort)senderPort, new Allow()))
        {
            guardedPort = ingress.LocalPort;
            receipts = ingress.Receipts.ToArray();
            if (receipts.Length != 3 ||
                WindowsWfpBackend.InspectFilters(receipts).Any(x => !x.Present || !x.Matches))
                throw new InvalidOperationException("The IPsec ingress rules are not observed in BFE.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var packet = new byte[32];
            var pending = ingress.ReceiveAsync(packet, deadline.Token);
            _ = await sender.SendToAsync(new byte[] { 0xA9 }, SocketFlags.None,
                new IPEndPoint(IPAddress.Loopback, guardedPort));
            try
            {
                _ = await pending;
                throw new InvalidOperationException("Unprotected UDP reached the guarded socket.");
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
        }

        if (WindowsWfpBackend.InspectFilters(receipts).Any(x => x.Present))
            throw new InvalidOperationException("Temporary WFP filters remain after closure.");
        await ExchangePlaintextAsync(sender, guardedPort);
        Console.WriteLine("PASS WFP local UDP blocked without IPsec; temporary filters removed and port reusable.");
    }

    private static async Task ExchangePlaintextAsync(Socket sender, ushort port)
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.ExclusiveAddressUse = true;
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, port));
        var destination = (IPEndPoint)receiver.LocalEndPoint!;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        byte[] packet = new byte[32];
        var pending = receiver.ReceiveAsync(packet.AsMemory(), SocketFlags.None, deadline.Token);
        _ = await sender.SendToAsync(new byte[] { 0xA9 }, SocketFlags.None, destination);
        if (await pending != 1 || packet[0] != 0xA9)
            throw new InvalidOperationException("The unguarded UDP control exchange failed.");
    }
}
