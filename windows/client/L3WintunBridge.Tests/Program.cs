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
    static async Task Main(string[] args)
    {
        if (args.SequenceEqual(new[] { "--commercial-guest-guard" }))
        {
            var id = Guid.Parse("12345678-1234-1234-1234-123456789abc");
            try { L3ServiceLab.ValidateGuest(id, "guest", "Microsoft Corporation", "Virtual Machine", true, id.ToString()); throw new Exception("unverified identity accepted"); }
            catch (InvalidDataException) { }
            try { L3ServiceLab.ValidateCurrentGuest(id); throw new Exception("unverified current guest accepted"); }
            catch (InvalidDataException) { }
            Console.WriteLine("PASS: commercial guest guard refuses unverified identities without system access");
            return;
        }
        await WintunEventWaitChecks.Run();
        TestConfig();
        TestActiveIpPair();
        await TestController();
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
        var rejectedReady = new List<bool>();
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(Transport(port: 99)), () => new FakeDevice(), CancellationToken.None, rejectedReady.Add); throw new Exception("admission refusée acceptée"); }
        catch (AuthenticationException) { }
        if (rejectedReady.Count != 0) throw new Exception("connected avant admission");
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(Transport()), () => throw new IOException("open"), CancellationToken.None, rejectedReady.Add); throw new Exception("ouverture refusée acceptée"); }
        catch (IOException) { }
        if (rejectedReady.Count != 0) throw new Exception("connected sans Wintun");
        bool checkedGuest = false, created = false;
        var createPolicy = policy with { CreateAdapter = true, TunnelType = "Kermaria Lab" };
        IL3WintunLab OpenCreation() => L3WintunBridgeLab.OpenAuthorized(createPolicy,
            () => checkedGuest = true, () => { created = true; return new FakeDevice(); });
        try { await L3WintunBridgeLab.RunCoreAsync(createPolicy, options, _ => Task.FromResult<IL3TransportLab>(Transport(port: 99)), OpenCreation, CancellationToken.None); throw new Exception("admission invalide acceptée"); }
        catch (AuthenticationException) { }
        if (checkedGuest || created) throw new Exception("création avant admission");
        try { L3WintunBridgeLab.OpenAuthorized(createPolicy, () => throw new InvalidDataException("hôte refusé"), () => { created = true; return new FakeDevice(); }); throw new Exception("hôte invalide accepté"); }
        catch (InvalidDataException) { }
        if (created) throw new Exception("création malgré refus VM");
        try { L3WintunBridgeLab.OpenAuthorized(createPolicy, null, () => { created = true; return new FakeDevice(); }); throw new Exception("autorisation absente acceptée"); }
        catch (AuthenticationException) { }
        using (OpenCreation()) { }
        if (!checkedGuest || !created) throw new Exception("création autorisée non transmise");
        var device = new FakeDevice(); var transport = Transport(); using var cts = new CancellationTokenSource();
        byte[] outgoing = Packet(ai,bi), incoming = Packet(bi,ai);
        device.Input.Enqueue(outgoing);
        await transport.Input.Writer.WriteAsync(new IpOverEthernetAdapter(b,a,bi,ai).EncodePacket(incoming));
        var readyStates = new System.Collections.Concurrent.ConcurrentQueue<bool>();
        Task run = L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(transport), () => device, cts.Token, r => readyStates.Enqueue(r));
        byte[] frame = await transport.Output.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        byte[] received = await device.Output.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        if (!new IpOverEthernetAdapter(b,a,bi,ai).DecodeFrame(frame).SequenceEqual(outgoing) || !received.SequenceEqual(incoming)) throw new Exception("TX/RX");
        cts.Cancel(); try { await run; throw new Exception("cancellation accepted"); } catch (OperationCanceledException) { }
        if (!device.Disposed || !transport.Disposed || transport.ReadInProgress || !readyStates.SequenceEqual(new[] { true, false })) throw new Exception("drain/readiness");
        var bad = Transport(); var dev2 = new FakeDevice();
        await bad.Input.Writer.WriteAsync(new byte[60]);
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(bad), () => dev2, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("bad frame accepted"); }
        catch (InvalidDataException) { }
        if (!dev2.Disposed || !bad.Disposed || dev2.Output.Reader.TryRead(out _)) throw new Exception("bad frame drain");
        var txBad = Transport(); var dev3 = new FakeDevice(); using var badStop = new CancellationTokenSource();
        dev3.Input.Enqueue(new byte[] { 0x60 }); // unsolicited IPv6: must never reach KVP3
        dev3.Input.Enqueue(Packet(ai, bi));
        Task filtered = L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(txBad), () => dev3, badStop.Token);
        byte[] permitted = await txBad.Output.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        if (!new IpOverEthernetAdapter(b,a,bi,ai).DecodeFrame(permitted).SequenceEqual(Packet(ai,bi)) || txBad.Output.Reader.TryRead(out _))
            throw new Exception("paquet local non autorisé transmis");
        badStop.Cancel(); try { await filtered; throw new Exception("cancellation accepted"); } catch (OperationCanceledException) { }
        if (!dev3.Disposed || !txBad.Disposed) throw new Exception("bad packet drain");
        var expiry = Transport(lifetime:4); var dev4 = new FakeDevice();
        try { await L3WintunBridgeLab.RunCoreAsync(policy, options, _ => Task.FromResult<IL3TransportLab>(expiry), () => dev4, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(7)); throw new Exception("expiry accepted"); } catch (AuthenticationException) { }
        if (!dev4.Disposed || !expiry.Disposed || expiry.ReadInProgress) throw new Exception("expiry drain");
        Console.WriteLine("PASS : refus préouverture, TX/RX, données invalides, expiration, annulation et drainage ; doubles sans réseau.");
    }
    static void TestActiveIpPair()
    {
        WintunIpConfigActive.ValidatePair(IPAddress.Parse("10.253.50.1"), IPAddress.Parse("10.253.50.2"));
        foreach (var pair in new[] {
            ("198.18.50.1", "198.18.50.2"), ("10.253.50.0", "10.253.50.2"),
            ("10.253.50.1", "10.253.50.3"), ("10.253.50.1", "10.253.50.5"),
            ("10.253.50.1", "10.253.50.1"), ("8.8.8.1", "8.8.8.2") })
        {
            try { WintunIpConfigActive.ValidatePair(IPAddress.Parse(pair.Item1), IPAddress.Parse(pair.Item2));
                throw new Exception("Paire active invalide acceptée"); }
            catch (InvalidDataException) { }
        }
        Console.WriteLine("PASS : profil IPv4 actif /30 privé sans réseau benchmark.");
    }
    static async Task TestController()
    {
        if (L3ControlPipeLab.Authorized(false, false, false) || L3ControlPipeLab.Authorized(true, true, true) ||
            !L3ControlPipeLab.Authorized(false, true, false) || !L3ControlPipeLab.Authorized(true, false, false)) throw new Exception("autorisation");
        const string challenge = "fresh";
        foreach (string bad in new[] { "{\"Version\":1,\"Challenge\":\"old\",\"Operation\":\"Connect\"}",
            "{\"Version\":1,\"Challenge\":\"fresh\",\"Operation\":\"shell\"}",
            "{\"Version\":1,\"Challenge\":\"fresh\",\"Operation\":\"Status\",\"extra\":1}" })
        {
            try { L3ControlPipeLab.Parse(bad, challenge); throw new Exception("requête acceptée"); }
            catch (InvalidDataException) { }
        }
        var started = new TaskCompletionSource<Action<bool>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new L3ControllerLab(async (ready, stop) => {
            started.SetResult(ready);
            try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
            ready(false); drained.SetResult(); await release.Task;
        }, _ => { });
        try { controller.Execute("Connect", false); throw new Exception("non admin accepté"); } catch (UnauthorizedAccessException) { }
        if (controller.Status != L3ControlState.Idle) throw new Exception("démarrage non idle");
        if (controller.Execute("Connect", true) != L3ControlState.Connecting) throw new Exception("connexion prématurée");
        Action<bool> signal = await started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        if (controller.Status != L3ControlState.Connecting) throw new Exception("faux Connected");
        signal(true);
        if (controller.Status != L3ControlState.Connected) throw new Exception("readiness perdue");
        if (controller.Execute("Disconnect", true) != L3ControlState.Disconnecting) throw new Exception("déconnexion");
        await drained.Task.WaitAsync(TimeSpan.FromSeconds(3));
        try { controller.Execute("Connect", true); throw new Exception("reconnexion avant drainage"); } catch (InvalidOperationException) { }
        Task stopTask = controller.StopAsync();
        if (stopTask.IsCompleted) throw new Exception("arrêt sans drainage");
        release.SetResult(); await stopTask.WaitAsync(TimeSpan.FromSeconds(3));
        if (controller.Status != L3ControlState.Idle) throw new Exception("arrêt incomplet");
        var failed = new L3ControllerLab((ready, token) => Task.FromException(new IOException()), _ => { });
        failed.Execute("Connect", true);
        for (int i = 0; i < 100 && failed.Status != L3ControlState.Faulted; i++) await Task.Delay(10);
        if (failed.Status != L3ControlState.Faulted) throw new Exception("échec non signalé");
        await failed.StopAsync();
        Console.WriteLine("PASS : commandes typées, refus non-admin, état et drainage sur doubles.");
    }
    static void TestConfig()
    {
        string json = """
        {"Mode":"LAB_ONLY","LocalMac":"020000000001","PeerMac":"020000000002",
         "LocalIp":"198.18.0.1","PeerIp":"198.18.0.2","Port":12,"Vlan":7,"Revision":4,
         "DllPath":"C:\\lab\\wintun.dll","AdapterName":"Kermaria Lab",
         "TransportLocalIp":"198.18.0.1","TransportRemoteIp":"198.18.0.2","TransportRemotePort":4433,
         "ServerName":"server","Organization":"org","Hub":"hub",
         "RootSha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
         "ClientSha256":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
        """;
        L3ServiceConfigLab Parse(string input) => L3ServiceLab.Parse(new MemoryStream(Encoding.UTF8.GetBytes(input)));
        var valid = Parse(json);
        const string uuid = "12345678-1234-1234-1234-123456789abc";
        string creation = json.Replace("\"Mode\":", $"\"CreateAdapter\":true,\"TunnelType\":\"Kermaria Lab\",\"ExpectedGuestSmbiosUuid\":\"{uuid}\",\"Mode\":");
        var createdConfig = Parse(creation);
        if (!createdConfig.Policy.CreateAdapter || createdConfig.Policy.TunnelType != "Kermaria Lab" || createdConfig.ExpectedGuestSmbiosUuid != Guid.Parse(uuid)) throw new Exception("options création non transmises");
        foreach (string badCreation in new[] {
            creation.Replace("LAB_ONLY", "PROD"), creation.Replace(uuid, "00000000-0000-0000-0000-000000000000"),
            creation.Replace(uuid, "ffffffff-ffff-ffff-ffff-ffffffffffff"), creation.Replace(uuid, "invalid"),
            creation.Replace("\"CreateAdapter\":true", "\"CreateAdapter\":false"),
            creation.Replace("\"CreateAdapter\":true,", ""),
            creation.Replace("\"TunnelType\":\"Kermaria Lab\",", ""),
            creation.Replace("\"ExpectedGuestSmbiosUuid\":\"" + uuid + "\",", ""),
            creation.Replace("Kermaria Lab\",\"ExpectedGuest", new string('a', 128) + "\",\"ExpectedGuest"),
            creation.Replace("Kermaria Lab\",\"ExpectedGuest", " bad \",\"ExpectedGuest") })
        {
            try { Parse(badCreation); throw new Exception("création invalide acceptée"); }
            catch (Exception e) when (e is InvalidDataException or ArgumentException or System.Text.Json.JsonException) { }
        }
        Guid expected = Guid.Parse(uuid);
        void Check(string? host, string? manufacturer, string? model, bool? hypervisor, string? actual) =>
            L3ServiceLab.ValidateGuest(expected, host, manufacturer, model, hypervisor, actual);
        try { Check("KVP-CLIENT", "Microsoft Corporation", "Virtual Machine", true, uuid); throw new Exception("unsigned LAB identity accepted"); } catch (InvalidDataException) { }
        foreach (var candidate in new (string?, string?, string?, bool?, string?)[] {
            ("KVP-CLIENT", "Dell Inc.", "PowerEdge", true, uuid), ("KVP-CLIENT", "Microsoft Corporation", "Virtual Machine", false, uuid),
            ("KVP-CLIENT", "Microsoft Corporation", "Virtual Machine", null, uuid), ("KVP-CLIENT", "Microsoft Corporation", "Virtual Machine", true, null),
            ("KVP-CLIENT", "Microsoft Corporation", "Virtual Machine", true, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            ("RDC-07", "Microsoft Corporation", "Virtual Machine", true, uuid), ("SRV-01", "Microsoft Corporation", "Virtual Machine", true, uuid),
            ("kermaria-srv-25", "Microsoft Corporation", "Virtual Machine", true, uuid), ("", "Microsoft Corporation", "Virtual Machine", true, uuid) })
        {
            try { Check(candidate.Item1, candidate.Item2, candidate.Item3, candidate.Item4, candidate.Item5); throw new Exception("VM invalide acceptée"); }
            catch (InvalidDataException) { }
        }

        if (valid.Policy.CreateAdapter || valid.Policy.DllSha256 != WintunDevice.OfficialAmd64Sha256 || valid.Policy.Revision != 4) throw new Exception("config binding");
        foreach (string bad in new[] {
            json.Replace("LAB_ONLY", "PROD"), json.Replace("\"Revision\":4", "\"Revision\":0"),
            json.Replace("\"Vlan\":7", "\"Vlan\":0"), json.Replace("\"Port\":12", "\"Port\":0"),
            json.Replace("020000000002", "020000000001"), json.Replace("198.18.0.2", "198.18.0.1"),
            json.Replace("198.18.0.2\",\"TransportRemotePort", "10.0.0.2\",\"TransportRemotePort"),
            json.Replace("wintun.dll", "evil.dll"), json.Replace("\"Mode\":", "\"Mode\":\"LAB_ONLY\",\"Mode\":"),
            json.Replace("\"Mode\":", "\"Extra\":1,\"Mode\":") })
        {
            try { Parse(bad); throw new Exception("configuration invalide acceptée"); }
            catch (Exception e) when (e is InvalidDataException or ArgumentException or System.Text.Json.JsonException) { }
        }
        var acl = new System.Security.AccessControl.FileSecurity();
        acl.SetOwner(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null));
        acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.WorldSid, null),
            System.Security.AccessControl.FileSystemRights.WriteData, System.Security.AccessControl.AccessControlType.Allow));
        try { PilotProfilesLab.CheckAcl(acl); throw new Exception("ACL permissive acceptée"); } catch (InvalidDataException) { }
        Console.WriteLine("PASS : configuration L3 stricte et refus ACL permissive.");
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
