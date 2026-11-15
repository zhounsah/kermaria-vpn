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
        var frames = new Queue<byte[]>([new byte[60], good]);
        int checks = 0, writes = 0;
        try
        {
            await L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(frames.Count > 0 ? frames.Dequeue() : null),
                () => checks++, frame => decoder.DecodeFrame(frame), value => { if (!value.SequenceEqual(packet)) throw new Exception("Paquet altéré"); writes++; return true; }, true, CancellationToken.None);
            throw new Exception("Fermeture du transport ignorée");
        }
        catch (EndOfStreamException) { }
        if (checks != 2 || writes != 1) throw new Exception("Trame étrangère injectée ou paquet valide perdu");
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
}
