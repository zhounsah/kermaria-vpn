using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Kermaria.Agent;

internal static class TapNativeAccessChecks
{
    internal static async Task RunAsync(Guid interfaceId, IPAddress localIp, IPAddress peerIp)
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVP_NATIVE_TAP_TEST") != "LAB_ONLY" ||
            localIp.AddressFamily != AddressFamily.InterNetwork || peerIp.AddressFamily != AddressFamily.InterNetwork ||
            localIp.Equals(peerIp))
            throw new InvalidOperationException("Explicit isolated TAP fixture required.");

        var specified = TapWindows6NativeDevice.Discover().Single(adapter => adapter.InterfaceGuid == interfaceId);
        var nic = NetworkInterface.GetAllNetworkInterfaces().Single(item => Guid.Parse(item.Id) == interfaceId);
        if (nic.OperationalStatus == OperationalStatus.Up ||
            !nic.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(localIp)) ||
            nic.GetIPProperties().GatewayAddresses.Count != 0)
            throw new InvalidOperationException("Expected a disconnected TAP fixture with its dedicated address and no gateway.");
        byte[] tapMac = Convert.FromHexString(specified.Binding.MacHex);
        byte[] peerMac = [2, 0, 0, 0, 0, 9];
        byte[] address = localIp.GetAddressBytes();
        byte[] peer = peerIp.GetAddressBytes();

        for (int connection = 1; connection <= 2; connection++)
        {
            await using var device = TapWindows6NativeDevice.OpenApproved(specified.Binding);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            device.SetMediaConnected(true);
            while (!NetworkInterface.GetAllNetworkInterfaces().Single(item => Guid.Parse(item.Id) == interfaceId)
                .GetIPProperties().UnicastAddresses.Any(item => item.Address.Equals(localIp) &&
                    item.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred))
                await Task.Delay(100, deadline.Token);

            await using var frames = new TapWindows6FrameTransport(device.Frames, () => true, leaveOpen: true);
            byte[] request = new byte[60];
            request.AsSpan(0, 6).Fill(255);
            peerMac.CopyTo(request, 6);
            request[12] = 8; request[13] = 6;
            request[15] = 1; request[16] = 8; request[18] = 6; request[19] = 4; request[21] = 1;
            peerMac.CopyTo(request, 22);
            peer.CopyTo(request, 28);
            address.CopyTo(request, 38);
            await frames.SendAsync(request, deadline.Token);
            while (true)
            {
                var reply = await frames.ReceiveAsync(deadline.Token);
                if (reply.Length >= 42 && reply.AsSpan(0, 6).SequenceEqual(peerMac) &&
                    reply.AsSpan(6, 6).SequenceEqual(tapMac) &&
                    BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(12)) == 0x0806 &&
                    BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(20)) == 2 &&
                    reply.AsSpan(28, 4).SequenceEqual(address) && reply.AsSpan(38, 4).SequenceEqual(peer))
                    break;
            }
            using var ping = new Ping();
            byte[] pingPayload = new byte[1472];
            var echo = ping.SendPingAsync(peerIp, 5000, pingPayload, new PingOptions(64, dontFragment: true));
            while (true)
            {
                var frame = await frames.ReceiveAsync(deadline.Token);
                if (frame.Length != 1514 || !frame.AsSpan(6, 6).SequenceEqual(tapMac) ||
                    !frame.AsSpan(0, 6).SequenceEqual(peerMac) ||
                    BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(12)) != 0x0800 ||
                    !WintunNativeChecks.TryMakeEchoReply(frame.AsSpan(14), address, peer))
                    continue;
                tapMac.CopyTo(frame, 0);
                peerMac.CopyTo(frame, 6);
                await frames.SendAsync(frame, deadline.Token);
                break;
            }
            var replyToPing = await echo;
            if (replyToPing.Status != IPStatus.Success || !replyToPing.Buffer.SequenceEqual(pingPayload))
                throw new IOException("Windows did not receive the full-sized echo reply.");
            device.SetMediaConnected(false);
            Console.WriteLine($"PASS native TAP connection {connection}: ARP broadcast/reply and 1500-byte IPv4 echo; Windows RTT {replyToPing.RoundtripTime} ms.");
        }
    }
}
