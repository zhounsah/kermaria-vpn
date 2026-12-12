using Kermaria.Agent;
using System.Buffers.Binary;
using System.Net;
using System.Security.Authentication;

internal static class L3QualificationTests
{
    private sealed class TestJournal(NetworkJournal? entry) : INetworkJournal
    {
        public NetworkJournal? Read() => entry;
        public void Save(NetworkJournal value) => entry = value;
        public void Clear() => entry = null;
    }

    private static byte[] Packet(IPAddress source, IPAddress destination)
    {
        byte[] packet = new byte[20]; packet[0] = 0x45; packet[3] = 20; packet[8] = 64; packet[9] = 1;
        source.GetAddressBytes().CopyTo(packet, 12); destination.GetAddressBytes().CopyTo(packet, 16);
        uint sum = 0;
        for (int i = 0; i < 20; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(i, 2));
        while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), (ushort)~sum);
        return packet;
    }

    private static async Task ExpectCancellation(Task task)
    {
        try { await task.WaitAsync(TimeSpan.FromSeconds(5)); }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException("L3 receive did not stop");
    }

    private static async Task Main(string[] args)
    {
        if (args is ["--password-grant-antireplay"])
        {
            await L3QualificationIdentityTests.RunPasswordGrantAntiReplay();
            return;
        }

        PasswordRouteOwnershipTests.Run();
        await CleanupFailureTests.Run();
        await PasswordReconnectTests.Run();
        await PasswordReconnectRouteTests.Run();
        await WintunStopLifecycleTests.Run();
        VerifyPairRouteAndInterface();
        VerifySignedDnsProviderRefusal();
        foreach (bool cancelDuringDecode in new[] { false, true })
        {
            using var stop = new CancellationTokenSource();
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var incoming = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
            int writes = 0, reads = 0;
            Task pump = L3ActiveSession.ReceiveAsync(token => { if (reads++ != 0) return ValueTask.FromCanceled<byte[]?>(token); entered.TrySetResult(); return new(incoming.Task); },
                () => { }, frame => { if (cancelDuringDecode) stop.Cancel(); return frame; },
                _ => { writes++; return true; }, false, stop.Token);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            if (!cancelDuringDecode) stop.Cancel();
            incoming.SetResult([0x45]);
            await ExpectCancellation(pump);
            if (writes != 0) throw new InvalidOperationException("L3 packet injected after cancellation");
        }
        byte[] localMac = [2, 0, 0, 0, 0, 1], peerMac = [2, 0, 0, 0, 0, 2];
        var local = IPAddress.Parse("10.253.0.1"); var peer = IPAddress.Parse("10.253.0.2");
        var decoder = new IpOverEthernetAdapter(localMac, peerMac, local, peer);
        var sender = new IpOverEthernetAdapter(peerMac, localMac, peer, local);
        byte[] packet = Packet(peer, local);
        byte[] frame = sender.EncodePacket(packet);
        var ungranted = IPAddress.Parse("10.253.1.1");
        try
        {
            _ = decoder.EncodePacket(Packet(local, ungranted));
            throw new InvalidOperationException("Ungranted IPv4 destination was encoded");
        }
        catch (InvalidDataException) { }
        byte[] ungrantedFrame = new IpOverEthernetAdapter(peerMac, localMac, ungranted, local)
            .EncodePacket(Packet(ungranted, local));
        using (var stop = new CancellationTokenSource())
        {
            int reads = 0, writes = 0;
            Task pump = L3ActiveSession.ReceiveAsync(token => ++reads switch
            {
                1 => ValueTask.FromResult<byte[]?>(new byte[60]), // foreign/malformed frame
                2 => ValueTask.FromResult<byte[]?>(ungrantedFrame),
                3 => ValueTask.FromResult<byte[]?>(frame),
                _ => ValueTask.FromCanceled<byte[]?>(token)
            }, () => { }, data => decoder.DecodeFrame(data), result =>
            {
                if (!result.SequenceEqual(packet)) throw new InvalidOperationException("L3 packet changed");
                writes++; stop.Cancel(); return true;
            }, true, stop.Token);
            await ExpectCancellation(pump);
            if (writes != 1) throw new InvalidOperationException("valid L3 frame was not forwarded exactly once");
        }
        using (var stop = new CancellationTokenSource())
        {
            int writes = 0, checks = 0;
            Task pump = L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(frame),
                () => { if (++checks == 2) throw new AuthenticationException("fixture revoked"); }, data => decoder.DecodeFrame(data),
                _ => { writes++; return true; }, true, stop.Token);
            try { await pump.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("revocation ignored"); }
            catch (AuthenticationException) { }
            if (writes != 0) throw new InvalidOperationException("revoked L3 packet injected");
        }
        using (var stop = new CancellationTokenSource())
        {
            Task pump = L3ActiveSession.ReceiveAsync(_ => ValueTask.FromResult<byte[]?>(null),
                () => { }, data => data, _ => true, false, stop.Token);
            try { await pump.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("EOF ignored"); }
            catch (EndOfStreamException) { }
        }
        Console.WriteLine("PASS L3 frames: profile pair, ungranted IPv4 source/destination, cancellation and authorization before injection");
        await L3QualificationIdentityTests.Run();
    }

    private static void VerifySignedDnsProviderRefusal()
    {
        var status = new ActiveSessionStatus("test-profile", "Kermaria", "test-org", "test-hub", null);
        try
        {
            WindowsCimNrptApi.RequireReversibleWrites();
            throw new InvalidOperationException("NRPT provider accepted signed DNS without reversible writes");
        }
        catch (NrptReversibleWritesUnavailableException error)
        {
            status.End(error, cancelled: false);
        }
        var failed = status.Read("Faulted");
        if (failed.DisconnectReason != "signed_dns_restitution_unavailable" || failed.Observation is not null)
            throw new InvalidOperationException("Signed DNS refusal was not reported by the session");

        L3ActiveSession.ReconcilePasswordDnsJournal(new TestJournal(null),
            _ => throw new InvalidOperationException("Empty journal should not read NRPT"));
        var dns = new SplitDns("lab.invalid", ["10.253.0.2"]);
        var previous = new NetworkJournal(
            new("test-profile", Guid.NewGuid(), Guid.NewGuid().ToString("D"), 1, ["10.253.0.2/32"], [dns], [], [dns]),
            [new(Guid.NewGuid(), "dns", dns.Suffix, dns.Servers[0])]);
        var retry = new ActiveSessionStatus("test-profile", "Kermaria", "test-org", "test-hub", null);
        var journal = new TestJournal(previous);
        try
        {
            L3ActiveSession.ReconcilePasswordDnsJournal(journal, _ => false);
            throw new InvalidOperationException("Signed networking accepted a pending DNS journal");
        }
        catch (PasswordDnsReconciliationRequiredException error)
        {
            retry.End(error, cancelled: false);
        }
        failed = retry.Read("Faulted");
        if (failed.DisconnectReason != "signed_dns_restitution_pending" || failed.Observation is not null || journal.Read() != previous)
            throw new InvalidOperationException("The pending DNS journal refusal was not reported by the session");
        L3ActiveSession.ReconcilePasswordDnsJournal(journal, operations => operations.SequenceEqual(previous.Operations));
        if (journal.Read() is not null) throw new InvalidOperationException("Proven absent DNS journal was not reconciled");
        journal.Save(previous);
        var intervening = previous with { ChangeSet = previous.ChangeSet with { SessionGeneration = Guid.NewGuid() } };
        try
        {
            L3ActiveSession.ReconcilePasswordDnsJournal(journal, _ => { journal.Save(intervening); return true; });
            throw new InvalidOperationException("A modified journal was reconciled using stale evidence");
        }
        catch (PasswordDnsReconciliationRequiredException) { }
        if (journal.Read() != intervening) throw new InvalidOperationException("Modified journal was cleared");
        Console.WriteLine("PASS signed DNS: provider refusal, pending journal retention and absence-only recovery");
    }

    private static void VerifyPairRouteAndInterface()
    {
        Guid interfaceId = Guid.NewGuid();
        WintunIpConfigActive.RequireInterfaceId(interfaceId, interfaceId.ToString("B"));
        foreach (string observed in new[] { Guid.NewGuid().ToString(), "unrelated-adapter" })
        {
            try
            {
                WintunIpConfigActive.RequireInterfaceId(interfaceId, observed);
                throw new InvalidOperationException("Wintun accepted an index belonging to another adapter");
            }
            catch (InvalidDataException) { }
        }

        const uint index = 17;
        uint source = ManagedNativeNetwork.Number(IPAddress.Parse("10.253.0.1"));
        var route = new NativeIpv4Route
        {
            InterfaceIndex = index,
            Type = 3,
            Destination = ManagedNativeNetwork.Number(IPAddress.Parse("10.253.0.0")),
            Mask = ManagedNativeNetwork.Number(IPAddress.Parse("255.255.255.252"))
        };
        if (!WintunIpConfigActive.IsOwnedPairRoute(route, index, source) ||
            WintunIpConfigActive.IsOwnedPairRoute(route, index + 1, source))
            throw new InvalidOperationException("Wintun selected the wrong IPv4 interface");
        var invalid = route;
        invalid.Type = 4;
        if (WintunIpConfigActive.IsOwnedPairRoute(invalid, index, source))
            throw new InvalidOperationException("Wintun accepted an indirect route");
        invalid = route;
        invalid.Mask = uint.MaxValue;
        if (WintunIpConfigActive.IsOwnedPairRoute(invalid, index, source) ||
            WintunIpConfigActive.IsOwnedPairRoute(route, index, ManagedNativeNetwork.Number(IPAddress.Parse("10.253.0.5"))))
            throw new InvalidOperationException("Wintun accepted a route outside the configured /30");
        Console.WriteLine("PASS Wintun pair selection: GUID ownership, exact connected /30 and refusal of indirect or foreign routes");
    }
}
