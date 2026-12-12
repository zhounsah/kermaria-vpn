using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Authentication;
using System.Text.Json;
using Kermaria.Agent;

internal static class L3QualificationRouting
{
    static void Refuses(Action action, string scenario)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new InvalidOperationException("Unexpected acceptance: " + scenario);
    }
    static byte[] Packet(string from, string to)
    {
        byte[] packet = new byte[20]; packet[0] = 0x45; packet[3] = 20; packet[8] = 64; packet[9] = 1;
        IPAddress.Parse(from).GetAddressBytes().CopyTo(packet, 12); IPAddress.Parse(to).GetAddressBytes().CopyTo(packet, 16);
        uint sum = 0; for (int i = 0; i < 20; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(i, 2));
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), (ushort)~sum);
        return packet;
    }
    static async Task Main()
    {
        byte[] clientMac = [2,0,0,0,0,1], routerMac = [2,0,0,0,0,2];
        var client = IPAddress.Parse("10.253.0.1"); var router = IPAddress.Parse("10.253.0.2");
        var codec = new IpOverEthernetAdapter(clientMac, routerMac, client, router);
        var reverse = new IpOverEthernetAdapter(routerMac, clientMac, router, client);
        byte[] normal = Packet("10.253.0.2", "10.253.0.1");
        if (!codec.DecodeFrame(reverse.EncodePacket(normal)).SequenceEqual(normal)) throw new InvalidOperationException("configured peer should work");
        Refuses(() => codec.EncodePacket(Packet("10.253.0.1", "10.254.0.2")), "remote destination");
        byte[] routed = reverse.EncodePacket(normal);
        Packet("10.254.0.2", "10.253.0.1").CopyTo(routed, 14);
        Refuses(() => codec.DecodeFrame(routed), "routed source");
        var granted = new IpOverEthernetAdapter(clientMac, routerMac, client, router, ["10.254.0.0/16"]);
        var outbound = Packet("10.253.0.1", "10.254.0.2");
        var frame = granted.EncodePacket(outbound);
        if (!frame.AsSpan(0, 6).SequenceEqual(routerMac) || !frame.AsSpan(6, 6).SequenceEqual(clientMac))
            throw new InvalidOperationException("routed packet must address the gateway MAC");
        if (!granted.DecodeFrame(routed).SequenceEqual(Packet("10.254.0.2", "10.253.0.1")))
            throw new InvalidOperationException("granted source refused");
        Refuses(() => granted.EncodePacket(Packet("10.253.0.1", "10.255.0.2")), "destination outside grant");
        Refuses(() => granted.EncodePacket(Packet("10.253.0.2", "10.254.0.2")), "spoofed local source");
        var badRouter = routed.ToArray(); badRouter[6] ^= 0x10;
        Refuses(() => granted.DecodeFrame(badRouter), "wrong router MAC");
        var outside = routed.ToArray(); Packet("10.255.0.2", "10.253.0.1").CopyTo(outside, 14);
        Refuses(() => granted.DecodeFrame(outside), "source outside grant");
        // ARP request format emitted by the server router, with broadcast
        // destination, authenticated router MAC, and the Wintun peer as target.
        byte[] arp = new byte[60]; Array.Fill(arp, (byte)0xff, 0, 6); routerMac.CopyTo(arp, 6);
        arp[12] = 8; arp[13] = 6; arp[14] = 0; arp[15] = 1; arp[16] = 8; arp[17] = 0;
        arp[18] = 6; arp[19] = 4; arp[20] = 0; arp[21] = 1;
        routerMac.CopyTo(arp, 22); router.GetAddressBytes().CopyTo(arp, 28); client.GetAddressBytes().CopyTo(arp, 38);
        Refuses(() => codec.DecodeFrame(arp), "ARP request");
        byte[] response = L3ActiveSession.CreateRouterArpReply(arp, clientMac, routerMac, client, router)
            ?? throw new InvalidOperationException("valid router request ignored");
        if (response.Length != 60 || !response.AsSpan(0, 6).SequenceEqual(routerMac) ||
            !response.AsSpan(6, 6).SequenceEqual(clientMac) || response[20] != 0 || response[21] != 2 ||
            !response.AsSpan(22, 6).SequenceEqual(clientMac) || !response.AsSpan(28, 4).SequenceEqual(client.GetAddressBytes()) ||
            !response.AsSpan(32, 6).SequenceEqual(routerMac) || !response.AsSpan(38, 4).SequenceEqual(router.GetAddressBytes()))
            throw new InvalidOperationException("incorrect bound ARP reply");
        foreach (int badOffset in new[] { 0, 6, 13, 14, 21, 22, 28, 32, 38, 59 })
        {
            var bad = arp.ToArray(); bad[badOffset] ^= 0x20;
            if (L3ActiveSession.CreateRouterArpReply(bad, clientMac, routerMac, client, router) is not null)
                throw new InvalidOperationException("invalid ARP field accepted at " + badOffset);
        }
        foreach (byte[] bad in new[] { arp[..59], arp.Concat(new byte[] { 0 }).ToArray() })
            if (L3ActiveSession.CreateRouterArpReply(bad, clientMac, routerMac, client, router) is not null)
                throw new InvalidOperationException("ARP with invalid size accepted");
        using (var stopped = new CancellationTokenSource())
        {
            int calls = 0, writes = 0, injections = 0;
            Task pump = L3ActiveSession.ReceiveAsync(token => ++calls == 1 ? ValueTask.FromResult<byte[]?>(arp) : ValueTask.FromResult<byte[]?>(null),
                () => { }, data => codec.DecodeFrame(data), _ => { injections++; return true; }, true, stopped.Token,
                (frame, token) => L3ActiveSession.TryReplyRouterArpAsync(frame, clientMac, routerMac, client, router, () => { },
                    (bytes, _) => { if (!bytes.Span.SequenceEqual(response)) throw new InvalidOperationException("unexpected ARP bytes"); writes++; return ValueTask.CompletedTask; }, token));
            try { await pump.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("EOF ignored"); } catch (EndOfStreamException) { }
            if (writes != 1 || injections != 0) throw new InvalidOperationException("ARP did not return exclusively to transport");
        }
        using (var revoked = new CancellationTokenSource())
        {
            int writes = 0; revoked.Cancel();
            try { await L3ActiveSession.TryReplyRouterArpAsync(arp, clientMac, routerMac, client, router, () => { },
                    (_, _) => { writes++; return ValueTask.CompletedTask; }, revoked.Token); throw new InvalidOperationException("cancelled ARP replied"); }
            catch (OperationCanceledException) { }
            if (writes != 0) throw new InvalidOperationException("ARP sent after cancellation");
        }
        using (var revoked = new CancellationTokenSource())
        {
            int writes = 0;
            try { await L3ActiveSession.TryReplyRouterArpAsync(arp, clientMac, routerMac, client, router,
                    () => throw new AuthenticationException("fixture revoked"),
                    (_, _) => { writes++; return ValueTask.CompletedTask; }, revoked.Token); throw new InvalidOperationException("revoked ARP replied"); }
            catch (AuthenticationException) { }
            if (writes != 0) throw new InvalidOperationException("ARP sent after refusal");
        }
        using (var revoked = new CancellationTokenSource())
        {
            int writes = 0;
            try { await L3ActiveSession.TryReplyRouterArpAsync(arp, clientMac, routerMac, client, router,
                    () => revoked.Cancel(), (_, _) => { writes++; return ValueTask.CompletedTask; }, revoked.Token); throw new InvalidOperationException("concurrent cancellation ignored"); }
            catch (OperationCanceledException) { }
            if (writes != 0) throw new InvalidOperationException("ARP sent after check cancelled");
        }
        using (var stop = new CancellationTokenSource())
        {
            int calls = 0, writes = 0;
            Task pump = L3ActiveSession.ReceiveAsync(token => ++calls == 1 ? ValueTask.FromResult<byte[]?>(arp) : ValueTask.FromResult<byte[]?>(null),
                () => { }, data => codec.DecodeFrame(data), _ => { writes++; return true; }, true, stop.Token);
            try { await pump.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("EOF ignored"); } catch (EndOfStreamException) { }
            if (writes != 0 || calls != 2) throw new InvalidOperationException("ARP injected into Wintun or not consumed");
        }
        // Ephemeral test CA, never persisted or added to a trust store.
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=L3 fixture root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] der = ca.Export(X509ContentType.Cert);
        var profile = new L3ActiveProfile("fixture", "L3 fixture", Convert.ToHexString(clientMac), Convert.ToHexString(routerMac),
            client.ToString(), router.ToString(), 1, 20, 1, "Wintun fixture", "192.0.2.10", "192.0.2.20", 443,
            "vpn.example.test", "fixture-org", "fixture-hub", Convert.ToHexString(SHA256.HashData(der)), "",
            DeploymentScope: "fixture-scope", TlsServerCertificateSha256: new string('B', 64), Authentication: "DirectoryPassword",
            TrustedRootDerBase64: Convert.ToBase64String(der));
        static byte[] Document(L3ActiveProfile p) => JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", [p]));
        _ = CommercialProfileImport.Validate(Document(profile));
        Refuses(() => CommercialProfileImport.Validate(Document(profile with { DnsServers = ["10.254.0.53"] })), "unsigned DNS override in Password profile");
        Refuses(() => CommercialProfileImport.Validate(Document(profile with { NetworkAccessEndpoint = "https://example.test/" })), "V1 certificate grant endpoint in Password profile");
        Console.WriteLine("PASS routing fixtures: bound ARP and approved-prefix IPv4 framing; the legacy Password path refuses IPv4 outside the /30, unsigned DNS and the V1 certificate endpoint. Native Wintun/DNS were not exercised.");
    }
}
