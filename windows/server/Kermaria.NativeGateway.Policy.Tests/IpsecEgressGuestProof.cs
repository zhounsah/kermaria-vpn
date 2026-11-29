using System.Net;
using System.Net.Sockets;
using Kermaria.NativeGateway.Policy;

internal static class IpsecEgressGuestProof
{
    internal static async Task Run()
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var target = (IPEndPoint)receiver.LocalEndPoint!;
        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        WindowsWfpBackend.RequireEncryptedUdp(sender);

        using (var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2)))
        {
            try { _ = await sender.SendToAsync(new byte[] { 0xD7 }, SocketFlags.None, target, deadline.Token); }
            catch (SocketException) { }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
        }
        using var receiveDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            _ = await receiver.ReceiveAsync(new byte[16].AsMemory(), SocketFlags.None, receiveDeadline.Token);
            throw new InvalidOperationException("An unencrypted receiver received the guarded UDP payload.");
        }
        catch (OperationCanceledException) when (receiveDeadline.IsCancellationRequested) { }
        Console.WriteLine("PASS encrypted-UDP socket sent no cleartext without an IPsec association.");
    }
}
