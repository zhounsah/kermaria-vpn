using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Principal;
using Kermaria.Agent;
using Kermaria.NativeGateway.Host;
using Kermaria.NativeVpn;

internal static class WintunOwnedRouteProof
{
    internal static async Task RunAsync(string driver, string? ipsecCandidateHash = null)
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVP_WINTUN_ROUTE_PROOF") != "LAB_ONLY")
            throw new UnauthorizedAccessException("Explicit native Wintun fixture required.");
        var authorization = new FixtureAuthorization();
        authorization.Check();
        var id = Guid.NewGuid();
        string name = "Kermaria Wintun fixture " + id.ToString("N");
        IPAddress local = IPAddress.Parse("10.254.253.161"), peer = IPAddress.Parse("10.254.253.162");
        WindowsL2tpDataPath.EnsureNewAdapterScope(name, id, local, peer);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        string instance;
        await using (var device = WintunDevice.Load(driver, WintunDevice.OfficialAmd64Sha256))
        {
            device.Open(name, create: true, "Kermaria fixture", id);
            if (device.GetInterfaceGuid() != id) throw new IOException("Requested adapter GUID was not observed.");
            instance = device.CreatedPnpInstance ?? throw new IOException("Owned adapter PnP identity missing.");
            device.Start();
            using var network = await WindowsL2tpDataPath.PrepareOwnedRouteAsync(device.GetInterfaceIndex(), id,
                name, local, peer, authorization, timeout.Token);
            try
            {
                WindowsL2tpDataPath.EnsureNewAdapterScope(name, id, local, peer);
                throw new InvalidOperationException("A second owner was accepted for the fixture interface.");
            }
            catch (UnauthorizedAccessException) { }
            using var ping = new Ping();
            var reply = ping.SendPingAsync(peer, 5000);
            while (true)
            {
                var packet = await device.ReadPacketAsync(timeout.Token);
                if (!TryReply(packet, local.GetAddressBytes(), peer.GetAddressBytes())) continue;
                if (!device.TryWritePacket(packet)) throw new IOException("Wintun refused the ICMP echo reply.");
                break;
            }
            if ((await reply).Status != IPStatus.Success) throw new IOException("The Windows IPv4 echo did not succeed.");
            Console.WriteLine("PASS Wintun owned IPv4 route and echo.");
            if (ipsecCandidateHash is not null)
                await IpsecPrivateListenerProof.RunAsync(Path.GetDirectoryName(driver)!, ipsecCandidateHash, local, timeout.Token);
        }
        if (WintunDevice.NativePnpDevicePresent(instance)) throw new IOException("The fixture adapter still exists.");
        await WindowsL2tpDataPath.WaitForAdapterRemovalAsync(name, id, local, peer);
        Console.WriteLine("PASS Wintun owned IPv4 route, echo and cleanup.");
    }

    private static bool TryReply(Span<byte> packet, ReadOnlySpan<byte> local, ReadOnlySpan<byte> peer)
    {
        if (packet.Length < 28 || packet[0] != 0x45 || packet[9] != 1 || packet[20] != 8 ||
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) != packet.Length ||
            !packet.Slice(12, 4).SequenceEqual(local) || !packet.Slice(16, 4).SequenceEqual(peer)) return false;
        peer.CopyTo(packet[12..]);
        local.CopyTo(packet[16..]);
        packet[20] = 0;
        Checksum(packet[..20], 10);
        Checksum(packet[20..], 2);
        return true;
    }

    private static void Checksum(Span<byte> data, int offset)
    {
        data.Slice(offset, 2).Clear();
        uint sum = 0;
        for (int i = 0; i + 1 < data.Length; i += 2)
            sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
        if (data.Length % 2 != 0) sum += (uint)data[^1] << 8;
        while (sum > ushort.MaxValue) sum = (sum & ushort.MaxValue) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(data[offset..], (ushort)~sum);
    }

    private sealed class FixtureAuthorization : INativeAuthorization
    {
        public void Check()
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!identity.IsSystem && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("The isolated Wintun fixture requires elevation.");
        }
    }
}
