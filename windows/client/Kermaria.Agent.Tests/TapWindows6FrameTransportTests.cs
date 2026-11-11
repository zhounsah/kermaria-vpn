using Kermaria.Agent;

internal static class TapWindows6FrameTransportTests
{
    internal static async Task RunAsync()
    {
        int passed = 0;
        void Check(bool value) { if (!value) throw new Exception("TAP frame test failed."); passed++; }
        byte[] Frame(ushort etherType, int length = 60)
        {
            byte[] bytes = new byte[length];
            Array.Fill(bytes, (byte)0xff, 0, 6); // destination broadcast
            bytes[6] = 0x02; bytes[7] = 0x12; bytes[8] = 0x34;
            bytes[9] = 0x56; bytes[10] = 0x78; bytes[11] = 0x9a;
            bytes[12] = (byte)(etherType >> 8);
            bytes[13] = (byte)etherType;
            return bytes;
        }
        void Reject(byte[] bytes)
        {
            try { TapWindows6FrameTransport.ValidateFrame(bytes); }
            catch (InvalidDataException) { passed++; return; }
            throw new Exception("Malformed Ethernet frame was accepted.");
        }
        byte[] arp = Frame(0x0806);
        TapWindows6FrameTransport.ValidateFrame(arp); passed++;
        byte[] dhcp = Frame(0x0800);
        TapWindows6FrameTransport.ValidateFrame(dhcp); passed++;
        byte[] vlan = Frame(0x8100);
        vlan[16] = 0x08; vlan[17] = 0x06;
        TapWindows6FrameTransport.ValidateFrame(vlan); passed++;
        Reject(arp[..13]);
        Reject(Frame(0x0800, TapWindows6FrameTransport.MaxFrameLength + 1));
        Reject(Frame(0x05dd)); // reserved EtherType
        Reject(Frame(1500));  // IEEE 802.3 length > payload
        Reject(Frame(0x8100, 16)); // incomplete VLAN header
        var badSource = (byte[])arp.Clone();
        badSource[6] = 0x01; Reject(badSource);
        Array.Clear(badSource, 6, 6); Reject(badSource);

        bool authorized = true;
        var read = new MemoryStream(arp, writable: true);
        await using (var transport = new TapWindows6FrameTransport(read, () => authorized))
        {
            byte[] received = await transport.ReceiveAsync(CancellationToken.None);
            Check(received.AsSpan().SequenceEqual(arp));
            authorized = false;
            try { await transport.ReceiveAsync(CancellationToken.None); throw new Exception("Revoked read accepted."); }
            catch (UnauthorizedAccessException) { passed++; }
        }
        authorized = true;
        var written = new MemoryStream();
        await using (var transport = new TapWindows6FrameTransport(written, () => authorized))
        {
            await transport.SendAsync(dhcp, CancellationToken.None);
            Check(written.ToArray().AsSpan().SequenceEqual(dhcp));
            authorized = false;
            try { await transport.SendAsync(arp, CancellationToken.None); throw new Exception("Revoked write accepted."); }
            catch (UnauthorizedAccessException) { passed++; }
            Check(written.ToArray().AsSpan().SequenceEqual(dhcp));
        }
        Console.WriteLine($"PASS TAP-Windows6 frame transport: {passed} checks, memory streams only; no driver opened.");
    }
}
