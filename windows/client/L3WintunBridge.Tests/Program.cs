using System.Buffers.Binary;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class BridgeTests
{
    static byte[] a = [2,0,0,0,0,1], b = [2,0,0,0,0,2];
    static IPAddress ai = IPAddress.Parse("198.18.0.1"), bi = IPAddress.Parse("198.18.0.2");
    static async Task Main()
    {
        using var key = RSA.Create(2048); using var rootKey = RSA.Create(2048);
        var req = new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var eku = new OidCollection(); eku.Add(new Oid("1.3.6.1.5.5.7.3.2")); req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var rr = new CertificateRequest("CN=root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rr.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var root = rr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var binding = new FrameBridgeBinding("instance", "org", "hub", "requested", 1);
        var options = new QuicTransportOptionsLab(new(ai, 0), new(bi, 4433), "server", root, cert, binding);
        var policy = new L3WintunPolicyLab("LAB_ONLY", a, b, ai, bi, 12, 7, 4, "unused", "unused", "unused");
        async Task Reject(L3WintunPolicyLab p, QuicTransportOptionsLab o, FakeTransport t, string name)
        {
            bool opened = false;
            try { await L3WintunBridgeLab.RunCoreAsync(p, o, _ => Task.FromResult<IL3TransportLab>(t), () => { opened = true; return new FakeDevice(); }, CancellationToken.None); }
            catch (Exception e) when (e is AuthenticationException or ArgumentException) { if (opened) throw new Exception(name + " opened"); return; }
            throw new Exception(name + " accepted");
        }
        FakeTransport Transport(byte[]? mac = null, uint port = 12, ushort vlan = 7, ulong rev = 4, long lifetime = 120) => new(Admission(cert, mac ?? a, port, vlan, rev, lifetime), binding);
        await Reject(policy with { Mode = "PROD" }, options, Transport(), "mode");
        await Reject(policy with { CreateAdapter = true }, options, Transport(), "create without type");
        await Reject(policy with { TunnelType = "Kermaria VPN" }, options, Transport(), "type without create");
        await Reject(policy, options, Transport(b), "mac");
        await Reject(policy, options, Transport(port:13), "port");
        await Reject(policy, options, Transport(vlan:8), "vlan");
        await Reject(policy, options, Transport(rev:5), "revision");
        await Reject(policy, options, Transport(lifetime:1), "expiry");
        await Reject(policy, options with { ClientCertificate = root }, Transport(), "client cert");
        var device = new FakeDevice(); var transport = Transport(); using var cts = new CancellationTokenSource();
        byte[] outgoing = Packet(ai,bi), incoming = Packet(bi,ai);
        device.Input.Enqueue(outgoing);
        await transport.Input.Writer.WriteAsync(new IpOverEthernetAdapter(b,a,bi,ai).EncodePacket(incoming));
        Task run = L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(transport), () => device, cts.Token);
        byte[] frame = await transport.Output.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        byte[] received = await device.Output.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        if (!new IpOverEthernetAdapter(b,a,bi,ai).DecodeFrame(frame).SequenceEqual(outgoing) || !received.SequenceEqual(incoming)) throw new Exception("TX/RX");
        cts.Cancel(); try { await run; throw new Exception("cancellation accepted"); } catch (OperationCanceledException) { }
        if (!device.Disposed || !transport.Disposed || transport.ReadInProgress) throw new Exception("drain");
        var bad = Transport(); var dev2 = new FakeDevice();
        await bad.Input.Writer.WriteAsync(new byte[60]);
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(bad), () => dev2, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("bad frame accepted"); }
        catch (InvalidDataException) { }
        if (!dev2.Disposed || !bad.Disposed || dev2.Output.Reader.TryRead(out _)) throw new Exception("bad frame drain");
        var txBad = Transport(); var dev3 = new FakeDevice(); dev3.Input.Enqueue(new byte[] { 0x60 });
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(txBad), () => dev3, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("bad packet accepted"); } catch (InvalidDataException) { }
        if (!dev3.Disposed || !txBad.Disposed || txBad.Output.Reader.TryRead(out _)) throw new Exception("bad packet drain");
        var expiry = Transport(lifetime:4); var dev4 = new FakeDevice();
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(expiry), () => dev4, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(7)); throw new Exception("expiry accepted"); } catch (AuthenticationException) { }
        if (!dev4.Disposed || !expiry.Disposed || expiry.ReadInProgress) throw new Exception("expiry drain");
        Console.WriteLine("PASS : refus préouverture, TX/RX, données invalides, expiration, annulation et drainage ; doubles sans réseau.");
    }
    static QuicAdmissionV3Lab Admission(X509Certificate2 cert, byte[] mac, uint port, ushort vlan, ulong rev, long lifetime)
    {
        byte[] x = new byte[102], nonce = Enumerable.Repeat((byte)3,16).ToArray(); "KVA3"u8.CopyTo(x); x[4]=3; x[5]=1; nonce.CopyTo(x,8); mac.CopyTo(x,24);
        BinaryPrimitives.WriteUInt16BigEndian(x.AsSpan(30),vlan); BinaryPrimitives.WriteUInt32BigEndian(x.AsSpan(32),port); BinaryPrimitives.WriteUInt64BigEndian(x.AsSpan(36),rev);
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds(); BinaryPrimitives.WriteUInt64BigEndian(x.AsSpan(44),(ulong)(now+lifetime)); x[52]=1;
        SHA256.HashData(cert.RawData).CopyTo(x,68); x[100]=3; x[101]=3;
        return QuicAdmissionV3Lab.Parse(x,Encoding.ASCII.GetBytes("orghub"),nonce,cert.RawData,"org","hub",now);
    }
    static byte[] Packet(IPAddress src, IPAddress dst)
    {
        byte[] p=new byte[20]; p[0]=0x45; p[3]=20; p[8]=64; p[9]=17; src.GetAddressBytes().CopyTo(p,12); dst.GetAddressBytes().CopyTo(p,16);
        uint sum=0; for(int i=0;i<20;i+=2) sum+=BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(i)); while(sum>65535) sum=(sum&65535)+(sum>>16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(10),(ushort)~sum); return p;
    }
    sealed class FakeDevice : IL3WintunLab
    {
        public System.Collections.Concurrent.ConcurrentQueue<byte[]> Input = new(); public Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>(); public bool Disposed;
        public byte[]? Read() => Input.TryDequeue(out var p) ? p : null;
        public bool Write(byte[] p) => Output.Writer.TryWrite(p);
        public void Dispose() => Disposed=true;
    }
    sealed class FakeTransport(QuicAdmissionV3Lab admission, FrameBridgeBinding binding) : IL3TransportLab
    {
        public Channel<byte[]> Input = Channel.CreateUnbounded<byte[]>(), Output = Channel.CreateUnbounded<byte[]>(); public bool Disposed, ReadInProgress;
        public FrameBridgeBinding Binding => binding with { Session=Convert.ToHexString(admission.SessionId.Span) }; public QuicAdmissionV3Lab Admission => admission;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) { ReadInProgress=true; try { return await Input.Reader.ReadAsync(token); } finally { ReadInProgress=false; } }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => Output.Writer.WriteAsync(frame.ToArray(),token);
        public ValueTask DisposeAsync() { Disposed=true; return ValueTask.CompletedTask; }
    }
}
