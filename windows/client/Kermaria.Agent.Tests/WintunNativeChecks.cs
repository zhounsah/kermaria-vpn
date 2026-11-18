using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using Kermaria.Agent;

internal static class WintunNativeChecks
{
    internal static async Task RunAsync(string dll, IPAddress local, IPAddress peer)
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVP_NATIVE_TAP_TEST") != "LAB_ONLY")
            throw new InvalidOperationException("Explicit isolated Wintun fixture required.");
        WintunIpConfigActive.ValidatePair(local, peer);
        const string name = "Kermaria Wintun I-O fixture";
        if (NetworkInterface.GetAllNetworkInterfaces().Any(item => item.Name == name))
            throw new InvalidOperationException("Refusing to change an existing adapter.");

        string instance;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using (var device = WintunDevice.Load(dll, WintunDevice.OfficialAmd64Sha256))
        {
            device.Open(name, create: true, "Kermaria", Guid.NewGuid());
            instance = device.CreatedPnpInstance ?? throw new IOException("Cannot identify the new Wintun fixture device.");
            device.Start();
            await using var network = await WintunIpConfigActive.ConfigureAsync(device, local, peer, limit.Token);
            using var ping = new Ping();
            var response = ping.SendPingAsync(peer, 5000);
            while (true)
            {
                var request = await device.ReadPacketAsync(limit.Token);
                if (!TryMakeEchoReply(request, local.GetAddressBytes(), peer.GetAddressBytes()))
                    continue;
                if (!device.TryWritePacket(request)) throw new IOException("Wintun rejected the echo reply.");
                break;
            }
            if ((await response).Status != IPStatus.Success)
                throw new IOException("Windows did not receive the Wintun echo reply.");
        }
        if (WintunDevice.NativePnpDevicePresent(instance))
            throw new IOException("Wintun fixture device remains after cleanup.");
        Console.WriteLine("PASS native Wintun: Windows IPv4 echo request/reply and owned adapter cleanup.");
    }

    internal static bool TryMakeEchoReply(Span<byte> packet, ReadOnlySpan<byte> local, ReadOnlySpan<byte> peer)
    {
        if (packet.Length < 28 || packet[0] != 0x45 || packet[9] != 1 || packet[20] != 8 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            !packet.Slice(12, 4).SequenceEqual(local) || !packet.Slice(16, 4).SequenceEqual(peer))
            return false;
        peer.CopyTo(packet[12..]);
        local.CopyTo(packet[16..]);
        packet[20] = 0;
        SetChecksum(packet[..20], 10);
        SetChecksum(packet[20..], 2);
        return true;
    }

    private static void SetChecksum(Span<byte> bytes, int field)
    {
        bytes.Slice(field, 2).Clear();
        uint sum = 0;
        for (int i = 0; i < bytes.Length; i += 2)
            sum += (uint)(bytes[i] << 8 | (i + 1 < bytes.Length ? bytes[i + 1] : 0));
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.Slice(field, 2), (ushort)~sum);
    }
}
