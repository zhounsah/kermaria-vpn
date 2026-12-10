using System.Net;
using Kermaria.Agent;

internal static class ActiveReceiveTests
{
    internal static async Task Run()
    {
        byte[] localMac = [2, 0, 0, 0, 0, 1], peerMac = [2, 0, 0, 0, 0, 2];
        var local = IPAddress.Parse("10.77.0.1"); var peer = IPAddress.Parse("10.77.0.2");
        var decoder = new IpOverEthernetAdapter(localMac, peerMac, local, peer);
        byte[] packet = new byte[20];
        packet[0] = 0x45; packet[3] = 20; packet[8] = 64; packet[9] = 1;
        peer.GetAddressBytes().CopyTo(packet, 12); local.GetAddressBytes().CopyTo(packet, 16);
        uint sum = 0;
        for (int i = 0; i < 20; i += 2) sum += (uint)((packet[i] << 8) | packet[i + 1]);
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
        ushort checksum = (ushort)~sum; packet[10] = (byte)(checksum >> 8); packet[11] = (byte)checksum;
        byte[] good = new IpOverEthernetAdapter(peerMac, localMac, peer, local).EncodePacket(packet);
        await VerifyIpv4OnlyWintun(decoder, good, packet);
        var frames = new Queue<byte[]>([new byte[60], good]);
        int checks = 0, writes = 0;
        try
        {
            await L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(frames.Count > 0 ? frames.Dequeue() : null),
                () => checks++, frame => decoder.DecodeFrame(frame), value => { if (!value.SequenceEqual(packet)) throw new Exception("Paquet altéré"); writes++; return true; }, true, CancellationToken.None);
            throw new Exception("Fermeture du transport ignorée");
        }
        catch (EndOfStreamException) { }
        // Check each received frame, then recheck the accepted frame before the Wintun write.
        if (checks != 3 || writes != 1) throw new Exception("Trame étrangère injectée ou paquet valide perdu");
        try
        {
            await L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(new byte[60]),
                () => throw new InvalidDataException("droits révoqués"), frame => decoder.DecodeFrame(frame), _ => true, true, CancellationToken.None);
            throw new Exception("Perte de droits masquée");
        }
        catch (InvalidDataException e) when (e.Message == "droits révoqués") { }
        try
        {
            await L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(new byte[60]),
                () => { }, _ => throw new InvalidDataException("route perdue"), _ => true, false, CancellationToken.None);
            throw new Exception("Erreur du mode réseau signé masquée");
        }
        catch (InvalidDataException e) when (e.Message == "route perdue") { }
        Console.WriteLine("PASS : RX active filtre une trame étrangère et propage la perte de droits (doubles)");
    }

    private static async Task VerifyIpv4OnlyWintun(IpOverEthernetAdapter codec, byte[] goodFrame, byte[] ipv4)
    {
        var ipv6 = new byte[48];
        ipv6[0] = 0x60;
        ipv6[5] = 8;
        ipv6[6] = 58;
        ipv6[7] = 64;
        IPAddress.Parse("fe80::2").GetAddressBytes().CopyTo(ipv6, 8);
        IPAddress.Parse("fe80::1").GetAddressBytes().CopyTo(ipv6, 24);
        ipv6[40] = 128;
        try
        {
            codec.EncodePacket(ipv6);
            throw new Exception("Émission IPv6 acceptée par le codec IPv4 Wintun");
        }
        catch (InvalidDataException) { }

        var ipv6Frame = new byte[14 + ipv6.Length];
        goodFrame.AsSpan(0, 12).CopyTo(ipv6Frame);
        ipv6Frame[12] = 0x86;
        ipv6Frame[13] = 0xdd;
        ipv6.CopyTo(ipv6Frame, 14);
        var frames = new Queue<byte[]>([ipv6Frame, goodFrame]);
        var packets = new List<byte[]>();
        try
        {
            await L3ActiveSession.ReceiveAsync(
                _ => ValueTask.FromResult<byte[]?>(frames.Count > 0 ? frames.Dequeue() : null),
                () => { }, frame => codec.DecodeFrame(frame), value => { packets.Add(value); return true; },
                discardInvalidFrames: true, CancellationToken.None);
            throw new Exception("Fermeture de la source ignorée");
        }
        catch (EndOfStreamException) { }

        if (packets.Count != 1 || !packets[0].SequenceEqual(ipv4))
            throw new Exception("IPv6 injecté dans Wintun ou contrôle IPv4 perdu");
        Console.WriteLine("PASS : Wintun actif conserve le contrat IPv4 en émission et en réception (doubles)");
    }
}
