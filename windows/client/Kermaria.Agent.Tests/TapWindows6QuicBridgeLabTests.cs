using System.Security.Authentication;

using System.Threading.Channels;
using Kermaria.Agent;

internal static class TapWindows6QuicBridgeLabTests
{
    private sealed class VirtualTap : Stream
    {
        internal readonly Channel<byte[]> Input = Channel.CreateUnbounded<byte[]>();
        internal readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default)
        {
            var frame = await Input.Reader.ReadAsync(stop);
            if (frame.Length > buffer.Length) throw new InvalidDataException("Frame exceeds TAP read limit");
            frame.AsSpan().CopyTo(buffer.Span);
            return frame.Length;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default) =>
            Output.Writer.WriteAsync(buffer.ToArray(), stop);
    }

    private sealed class VirtualQuic(FrameBridgeBinding binding) : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding { get; } = binding;
        internal readonly Channel<byte[]> Input = Channel.CreateUnbounded<byte[]>();
        internal readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) =>
            await Input.Reader.ReadAsync(stop);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) =>
            Output.Writer.WriteAsync(frame.ToArray(), stop);
    }

    private static byte[] Ethernet(byte[] source, byte[] destination, ushort type = 0x0806)
    {
        byte[] frame = new byte[60];
        source.CopyTo(frame, 6);
        destination.CopyTo(frame, 0);
        frame[12] = (byte)(type >> 8);
        frame[13] = (byte)type;
        return frame;
    }

    private static async Task Deny<T>(Task task) where T : Exception
    {
        try { await task; }
        catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name + " not raised.");
    }

    internal static async Task RunAsync()
    {
        int passed = 0;
        void Check(bool success, string label) { if (!success) throw new Exception(label); passed++; }
        var binding = new FrameBridgeBinding("ABCD1234", "org-lab", "hub-lab", "KVP3session", 1);
        byte[] mac = [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a];
        byte[] remote = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
        byte[] broadcast = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        var tx = Ethernet(mac, broadcast);
        var rx = Ethernet(remote, mac, 0x0800);
        bool admitted = true;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var tap = new VirtualTap();
        var quic = new VirtualQuic(binding);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        var run = TapWindows6QuicBridgeLab.RunBoundAsync(binding, tap, mac, quic, () => admitted, stop.Token);
        await tap.Input.Writer.WriteAsync(tx, timeout.Token);
        await quic.Input.Writer.WriteAsync(rx, timeout.Token);
        Check((await quic.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(tx), "TAP to admitted QUIC failed");
        Check((await tap.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(rx), "QUIC to TAP failed");
        await tap.Input.Writer.WriteAsync(tx[..42], timeout.Token);
        Check((await quic.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(tx),
            "TAP did not add the Ethernet minimum padding to ARP");
        byte[] multicast = [0x33, 0x33, 0, 0, 0, 1];
        var ipv6 = Ethernet(remote, multicast, 0x86dd);
        await quic.Input.Writer.WriteAsync(ipv6, timeout.Token);
        Check((await tap.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(ipv6),
            "IPv6 multicast should reach the TAP unchanged");
        var outgoingIpv6 = Ethernet(mac, multicast, 0x86dd);
        await tap.Input.Writer.WriteAsync(outgoingIpv6, timeout.Token);
        Check((await quic.Output.Reader.ReadAsync(timeout.Token)).SequenceEqual(outgoingIpv6),
            "IPv6 multicast from TAP should reach the admitted transport unchanged");
        stop.Cancel();
        await Deny<OperationCanceledException>(run);
        Check(tap.CanRead, "Borrowed TAP device was closed");
        // Once OFF has cancelled the bridge, later frames must not be sent over
        // the session. A future DHCP cleanup must not reopen this security gate.
        await tap.Input.Writer.WriteAsync(tx, timeout.Token);
        Check(!quic.Output.Reader.TryRead(out _), "TAP frame forwarded after session cancellation");

        // A transport failure must terminate both frame pumps before any later
        // restoration work can begin; the device itself stays owned by caller.
        using var dropTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var dropTap = new VirtualTap();
        var dropTransport = new VirtualQuic(binding);
        var dropRun = TapWindows6QuicBridgeLab.RunBoundAsync(binding, dropTap, mac,
            dropTransport, () => true, dropTimeout.Token);
        await dropTap.Input.Writer.WriteAsync(tx, dropTimeout.Token);
        Check((await dropTransport.Output.Reader.ReadAsync(dropTimeout.Token)).SequenceEqual(tx), "Transport fixture did not start");
        dropTransport.Input.Writer.TryComplete(new IOException("fixture transport loss"));
        await Deny<System.Threading.Channels.ChannelClosedException>(dropRun);
        await dropTap.Input.Writer.WriteAsync(tx, dropTimeout.Token);
        Check(dropTap.CanRead && !dropTransport.Output.Reader.TryRead(out _), "TAP frame forwarded after transport failure");

        await Deny<AuthenticationException>(TapWindows6QuicBridgeLab.RunBoundAsync(
            binding, new VirtualTap(), mac, new VirtualQuic(binding with { Hub = "other" }),
            () => true, timeout.Token));
        passed++;
        await Deny<AuthenticationException>(TapWindows6QuicBridgeLab.RunBoundAsync(
            binding, new VirtualTap(), mac, new VirtualQuic(binding),
            () => false, timeout.Token));
        passed++;

        using var macStop = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var tapWrongSource = new VirtualTap();
        var remoteEndpoint = new VirtualQuic(binding);
        var wrongSource = Ethernet(remote, broadcast);
        var wrongRun = TapWindows6QuicBridgeLab.RunBoundAsync(
            binding, tapWrongSource, mac, remoteEndpoint, () => true, macStop.Token);
        await tapWrongSource.Input.Writer.WriteAsync(wrongSource, macStop.Token);
        await Deny<InvalidDataException>(wrongRun);
        Check(!remoteEndpoint.Output.Reader.TryRead(out _), "Forged source MAC was forwarded");

        var tapWrongDest = new VirtualTap();
        var quicWrongDest = new VirtualQuic(binding);
        using var destStop = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var destRun = TapWindows6QuicBridgeLab.RunBoundAsync(
            binding, tapWrongDest, mac, quicWrongDest, () => true, destStop.Token);
        await quicWrongDest.Input.Writer.WriteAsync(Ethernet(remote, remote), destStop.Token);
        await Deny<InvalidDataException>(destRun);
        Check(!tapWrongDest.Output.Reader.TryRead(out _), "Forged destination MAC was delivered");

        using var vlanStop = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var vlanTap = new VirtualTap();
        var vlanQuic = new VirtualQuic(binding);
        var vlanRun = TapWindows6QuicBridgeLab.RunBoundAsync(
            binding, vlanTap, mac, vlanQuic, () => true, vlanStop.Token);
        await vlanTap.Input.Writer.WriteAsync(Ethernet(mac, broadcast, 0x8100), vlanStop.Token);
        await Deny<InvalidDataException>(vlanRun);
        Check(!vlanQuic.Output.Reader.TryRead(out _), "Unapproved VLAN trunk forwarded");

        new TapWindows6Binding(Guid.NewGuid(), @"ROOT\TAP0901\0000", "02123456789A").Validate();
        passed++;
        try { new TapWindows6Binding(Guid.Empty, @"ROOT\TAP0901\0000", "02123456789A").Validate(); throw new Exception("Empty identity accepted"); }
        catch (InvalidDataException) { passed++; }
        try { new TapWindows6Binding(Guid.NewGuid(), @"ROOT\TAP0901\0000", "01123456789A").Validate(); throw new Exception("Multicast MAC accepted"); }
        catch (InvalidDataException) { passed++; }

        byte[] valid = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-tap-lab-v1", guest_uuid = Guid.NewGuid(),
            organization = "org-lab", interface_id = Guid.NewGuid(),
            pnp_instance_id = @"ROOT\NET\0001", mac_hex = "00FF4BE5D8FC", revision = 2
        });
        Check(TapWindows6LabStart.ValidManifestBytes(valid), "Protected TAP manifest rejected");
        Check(!TapWindows6LabStart.ValidManifestBytes("not-json"u8), "Malformed manifest accepted");
        Check(!TapWindows6LabStart.ValidManifestBytes("{}"u8), "Empty manifest accepted");
        // Revocation without traffic must not leave a TAP media session alive.
        bool idleAuthorized = true;
        using var idleTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var idleRun = TapWindows6QuicBridgeLab.RunBoundAsync(binding, new VirtualTap(), mac,
            new VirtualQuic(binding), () => idleAuthorized, idleTimeout.Token);
        await Task.Delay(160, idleTimeout.Token);
        idleAuthorized = false;
        await Deny<AuthenticationException>(idleRun);
        passed++;
        Console.WriteLine($"PASS TAP/QUIC boundary: {passed} checks; endpoints in memory; no native driver or network.");
    }
}
