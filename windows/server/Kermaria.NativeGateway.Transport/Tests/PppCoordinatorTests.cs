using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Kermaria.NativeGateway.Transport.L2tp;
using Kermaria.NativeGateway.Transport.Ppp;

internal static class PppCoordinatorTests
{
    internal static int Run()
    {
        int n = 0;
        void Check(bool value, string name) { if (!value) throw new Exception("PPP coordinator: " + name); n++; }
        static L2tpAvp A16(ushort type, ushort value) { byte[] b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, value); return new(true, false, 0, type, b); }
        static L2tpAvp A32(ushort type, uint value) { byte[] b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, value); return new(true, false, 0, type, b); }
        static byte[] Control(ushort t, ushort s, ushort ns, ushort nr, params L2tpAvp[] avps) => L2tpControlCodec.Encode(new(t, s, ns, nr, avps));
        static byte[] Data(ushort protocol, ReadOnlySpan<byte> body)
        {
            byte[] b = new byte[12 + body.Length]; BinaryPrimitives.WriteUInt16BigEndian(b, 0x4002);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), (ushort)b.Length); BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(4), 100);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(6), 200); b[8] = 255; b[9] = 3;
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(10), protocol); body.CopyTo(b.AsSpan(12)); return b;
        }
        static ReadOnlySpan<byte> Body(byte[] b) => b.AsSpan(12);
        L2tpPppCoordinator New(DateTimeOffset expiry, TimeProvider? time = null) => new(Guid.NewGuid(), "attested", 100, 200, "server"u8,
            expiry, IPAddress.Parse("10.8.0.1"), IPAddress.Parse("10.8.0.2"), "User"u8, "clientPass", 7, 8, clock: time);
        void Establish(L2tpPppCoordinator c, string token = "attested")
        {
            var sccrq = Control(0, 0, 0, 0, A16(0, 1), A16(2, 0x100), A32(3, 3), new(true, false, 0, 7, "peer"u8.ToArray()), A16(9, 300));
            Check(c.ProcessControl(token, sccrq).Disposition == L2tpControlDisposition.Accepted, "SCCRQ");
            Check(c.ProcessControl(token, Control(100, 0, 1, 1, A16(0, 3))).Disposition == L2tpControlDisposition.Accepted, "SCCCN");
            Check(c.ProcessControl(token, Control(100, 0, 2, 1, A16(0, 10), A16(14, 400), A32(15, 1))).Disposition == L2tpControlDisposition.Accepted, "ICRQ");
            Check(c.ProcessControl(token, Control(100, 200, 3, 2, A16(0, 12), A32(24, 1000000), A32(19, 1))).Disposition == L2tpControlDisposition.Accepted, "ICCN");
        }

        var unit = new PppLcpNegotiator(5);
        byte[] local = unit.LocalRequest();
        Check(local.AsSpan(8, 5).SequenceEqual(Convert.FromHexString("0305C22381")), "local request requires MSCHAPv2");
        byte[] badAck = local.ToArray(); badAck[0] = 2; badAck[^1] ^= 1;
        Check(!unit.TryProcess(badAck, out _) && !unit.IsOpen, "altered ack rejected");
        Check(unit.TryProcess([1, 9, 0, 8, 7, 2, 8, 2], out var rejected) && rejected!.SequenceEqual(new byte[] { 4, 9, 0, 8, 7, 2, 8, 2 }), "compression rejected");
        Check(unit.TryProcess([1, 10, 0, 8, 1, 4, 0, 100], out var nak) && nak!.SequenceEqual(new byte[] { 3, 10, 0, 8, 1, 4, 5, 220 }), "small MRU nak");
        Check(!unit.TryProcess([1, 2, 0, 8, 1, 6, 0, 1], out _), "malformed LCP option");
        var refuse = new PppLcpNegotiator(10);
        Check(refuse.TryProcess([4, 10, 0, 9, 3, 5, 0xc2, 0x23, 0x81], out _) && refuse.IsClosed, "MSCHAPv2 rejection closes");

        using var coordinator = New(DateTimeOffset.UtcNow.AddMinutes(2));
        Check(!coordinator.TryStartLcp("attested", 1, out _) && !coordinator.DataOpen, "closed before L2TP");
        Establish(coordinator);
        Check(!coordinator.TryStartLcp("other", 1, out _), "LCP rejects other peer");
        Check(coordinator.TryStartLcp("attested", 1, out var lcpWire), "start LCP bound to peer");
        Check(!coordinator.ProcessData("attested", Data(0x21, [0x45])).Accepted && !coordinator.TrySendIpv4("attested", [0x45], out _), "IP blocked before LCP");
        Check(!coordinator.ProcessData("attested", Data(0x8021, [1, 9, 0, 4])).Accepted &&
            !coordinator.ProcessData("attested", Data(0xc223, [2, 7, 0, 4])).Accepted, "IPCP and CHAP blocked before LCP");
        var peerRequest = coordinator.ProcessData("attested", Data(0xc021, [1, 2, 0, 8, 1, 4, 5, 220]));
        Check(peerRequest.Accepted && peerRequest.Replies.Count == 1 && Body(peerRequest.Replies[0])[0] == 2 && !coordinator.DataOpen, "peer LCP ACK");
        byte[] ack = Body(lcpWire).ToArray(); ack[0] = 2;
        var challenge = coordinator.ProcessData("attested", Data(0xc021, ack));
        Check(challenge.Accepted && challenge.Replies.Count == 1 && challenge.Replies[0][10] == 0xc2 && challenge.Replies[0][11] == 0x23 && !coordinator.DataOpen, "challenge only after two LCP ACKs");
        Check(!coordinator.ProcessData("attested", Data(0x21, [0x45])).Accepted && !coordinator.TrySendIpv4("attested", [0x45], out _), "IP blocked before authentication");
        byte[] response = ClientResponse(Body(challenge.Replies[0]));
        var authenticated = coordinator.ProcessData("attested", Data(0xc223, response));
        Check(authenticated.Accepted && authenticated.Replies.Count == 2 && authenticated.Replies[0][12] == 3 && authenticated.Replies[1][10] == 0x80 && !coordinator.DataOpen, "actual MSCHAPv2 then IPCP");
        Check(!coordinator.ProcessData("attested", Data(0x21, [0x45])).Accepted, "IP blocked before IPCP");
        byte[] ipcpAck = Body(authenticated.Replies[1]).ToArray(); ipcpAck[0] = 2;
        Check(coordinator.ProcessData("attested", Data(0x8021, ipcpAck)).Accepted && !coordinator.DataOpen, "one IPCP direction insufficient");
        var peerIpcp = coordinator.ProcessData("attested", Data(0x8021, [1, 9, 0, 10, 3, 6, 10, 8, 0, 2]));
        Check(peerIpcp.Accepted && Body(peerIpcp.Replies[0])[0] == 2 && coordinator.DataOpen, "both IPCP directions open");
        var ip = coordinator.ProcessData("attested", Data(0x21, [0x45, 0, 0, 20]));
        Check(ip.Accepted && ip.Ipv4Packet!.SequenceEqual(new byte[] { 0x45, 0, 0, 20 }) && coordinator.TrySendIpv4("attested", [0x45, 1], out var sent) &&
            sent.AsSpan(4, 4).SequenceEqual(new byte[] { 1, 44, 1, 144 }), "IPv4 open and peer IDs");
        Check(!coordinator.ProcessData("other", Data(0x21, [0x45])).Accepted && !coordinator.TrySendIpv4("other", [0x45], out _), "wrong association blocked");
        Check(!coordinator.ProcessData("attested", Data(0x21, [0x45, 1]).AsSpan(0, 8)).Accepted, "malformed data blocked");
        var changedIpcp = coordinator.ProcessData("attested", Data(0x8021, [1, 10, 0, 10, 3, 6, 10, 8, 0, 3]));
        Check(changedIpcp.Accepted && Body(changedIpcp.Replies[0])[0] == 3 && !coordinator.DataOpen &&
            !coordinator.TrySendIpv4("attested", [0x45], out _), "IPCP renegotiation closes data gate");
        Check(coordinator.ProcessData("attested", Data(0x8021, [1, 11, 0, 10, 3, 6, 10, 8, 0, 2])).Accepted && coordinator.DataOpen, "approved IPCP reopens gate");
        var renegotiate = coordinator.ProcessData("attested", Data(0xc021, [1, 3, 0, 4]));
        Check(!renegotiate.Accepted && !coordinator.DataOpen && !coordinator.TrySendIpv4("attested", [0x45], out _), "renegotiation closes authenticated data path");
        using var failed = New(DateTimeOffset.UtcNow.AddMinutes(2));
        Establish(failed);
        Check(failed.TryStartLcp("attested", 3, out var failedLcp), "start failed-auth fixture");
        failed.ProcessData("attested", Data(0xc021, [1, 2, 0, 4]));
        var failedAck = Body(failedLcp).ToArray(); failedAck[0] = 2;
        var failedChallenge = failed.ProcessData("attested", Data(0xc021, failedAck));
        var wrongResponse = ClientResponse(Body(failedChallenge.Replies[0])); wrongResponse[29] ^= 1;
        Check(!failed.ProcessData("attested", Data(0xc223, wrongResponse)).Accepted && !failed.DataOpen &&
            !failed.ProcessData("attested", Data(0xc223, ClientResponse(Body(failedChallenge.Replies[0])))).Accepted, "bad response consumes challenge and closes lease");
        var time = new FakeTime();
        using var expired = New(time.GetUtcNow().AddSeconds(1), time);
        Establish(expired); time.Advance();
        Check(!expired.TryStartLcp("attested", 1, out _) && !expired.DataOpen, "expiry closes");
        // The association tokens below are injected fixtures, not proof that
        // Windows attaches a real IPsec SA to each received datagram.
        L2tpPppCoordinator Isolated(string token, string address, string user) => new(Guid.NewGuid(), token, 100, 200, "server"u8,
            DateTimeOffset.UtcNow.AddMinutes(2), IPAddress.Parse("10.8.0.1"), IPAddress.Parse(address),
            System.Text.Encoding.ASCII.GetBytes(user), "clientPass", 7, 8);
        void OpenPpp(L2tpPppCoordinator c, string token, string user, byte lastOctet)
        {
            Check(c.TryStartLcp(token, 1, out var request), "parallel LCP starts");
            Check(c.ProcessData(token, Data(0xc021, [1, 2, 0, 8, 1, 4, 5, 220])).Accepted, "parallel peer LCP");
            byte[] localAck = Body(request).ToArray(); localAck[0] = 2;
            var chap = c.ProcessData(token, Data(0xc021, localAck));
            Check(chap.Accepted && chap.Replies.Count == 1, "parallel CHAP challenge");
            var auth = c.ProcessData(token, Data(0xc223, ClientResponse(Body(chap.Replies[0]), user)));
            Check(auth.Accepted && auth.Replies.Count == 2, "parallel CHAP accepted");
            byte[] localIpcp = Body(auth.Replies[1]).ToArray(); localIpcp[0] = 2;
            Check(c.ProcessData(token, Data(0x8021, localIpcp)).Accepted, "parallel local IPCP");
            Check(c.ProcessData(token, Data(0x8021, [1, 9, 0, 10, 3, 6, 10, 8, 0, lastOctet])).Accepted && c.DataOpen,
                "parallel peer IPCP opens data");
        }
        using var first = Isolated("sa-a", "10.8.0.2", "User");
        using var second = Isolated("sa-b", "10.8.0.3", "User2");
        Establish(first, "sa-a"); Establish(second, "sa-b");
        OpenPpp(first, "sa-a", "User", 2); OpenPpp(second, "sa-b", "User2", 3);
        Check(first.LeaseId != second.LeaseId && first.DataOpen && second.DataOpen, "two independent PPP leases");
        Check(!first.ProcessData("sa-b", Data(0x21, [0x45])).Accepted &&
            !second.ProcessData("sa-a", Data(0x21, [0x45])).Accepted && first.DataOpen && second.DataOpen,
            "crossed association tokens refused without closing the other PPP lease");
        first.Dispose();
        Check(!first.DataOpen && !first.TrySendIpv4("sa-a", [0x45], out _) && second.DataOpen &&
            second.ProcessData("sa-b", Data(0x21, [0x45])).Accepted && second.TrySendIpv4("sa-b", [0x45], out _),
            "closing first PPP lease leaves second usable");
        return n;
    }

    // Independent test-client calculation for the public RFC 2759 example password NT hash.
    private static byte[] ClientResponse(ReadOnlySpan<byte> challenge, string user = "User")
    {
        byte[] peer = Convert.FromHexString("21402324255E262A28295F2B3A337C7E");
        byte[] name = System.Text.Encoding.ASCII.GetBytes(user);
        byte[] input = new byte[32 + name.Length]; peer.CopyTo(input, 0); challenge.Slice(5, 16).CopyTo(input.AsSpan(16)); name.CopyTo(input, 32);
        byte[] digest = SHA1.HashData(input); byte[] hash = Convert.FromHexString("44EBBA8D5312B8D611474411F56989AE0000000000");
        byte[] response = new byte[54 + name.Length]; response[0] = 2; response[1] = challenge[1]; response[3] = checked((byte)response.Length); response[4] = 49; peer.CopyTo(response, 5); name.CopyTo(response, 54);
        for (int i = 0; i < 3; i++)
        {
            var s = hash.AsSpan(i * 7, 7); byte[] k = new byte[8];
            k[0] = (byte)(s[0] & 0xfe); k[1] = (byte)((s[0] << 7 | s[1] >> 1) & 0xfe); k[2] = (byte)((s[1] << 6 | s[2] >> 2) & 0xfe);
            k[3] = (byte)((s[2] << 5 | s[3] >> 3) & 0xfe); k[4] = (byte)((s[3] << 4 | s[4] >> 4) & 0xfe);
            k[5] = (byte)((s[4] << 3 | s[5] >> 5) & 0xfe); k[6] = (byte)((s[5] << 2 | s[6] >> 6) & 0xfe); k[7] = (byte)(s[6] << 1);
            for (int j = 0; j < 8; j++) k[j] |= (byte)((System.Numerics.BitOperations.PopCount(k[j]) & 1) ^ 1);
            using var des = DES.Create(); des.Mode = CipherMode.ECB; des.Padding = PaddingMode.None; des.Key = k;
            des.EncryptEcb(digest.AsSpan(0, 8), response.AsSpan(29 + i * 8, 8), PaddingMode.None);
        }
        return response;
    }

    private sealed class FakeTime : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance() => now += TimeSpan.FromSeconds(1);
    }
}
