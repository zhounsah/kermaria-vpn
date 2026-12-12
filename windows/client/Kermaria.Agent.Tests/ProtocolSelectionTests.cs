using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal static class ProtocolSelectionTests
{
    internal static void Run()
    {
        static void Check(bool ok) { if (!ok) throw new Exception("Contrat de sélection VPN violé"); }
        static void Reject(Action action)
        {
            try { action(); } catch (Exception e) when (e is InvalidDataException or JsonException) { return; }
            throw new Exception("Requête incohérente acceptée");
        }
        string nonce = new('A', 64), forwardedNonce = new('B', 64);
        var catalog = VpnProtocols.Catalog();
        string[] expected = [VpnProtocols.Kermaria, VpnProtocols.Ikev2, VpnProtocols.L2tpIpsec, VpnProtocols.WireGuard];
#if KVP_OPENVPN_CANDIDATE
        expected = [.. expected, VpnProtocols.OpenVpn];
#endif
        Check(catalog.Select(protocol => protocol.Id).SequenceEqual(expected));
        foreach (var configured in catalog.Select(p => p.Id))
        {
            foreach (var requested in catalog.Select(p => p.Id))
            {
                string decision = ActiveProtocolSelection.Decide(configured, requested);
                Check(decision == (configured != requested ? "protocol_mismatch" :
                    "accepted"));
                if (configured == requested) ActiveProtocolSelection.RequireSelected(configured, requested);
                else Reject(() => ActiveProtocolSelection.RequireSelected(configured, requested));
            }
            var request = new L3ActiveControlRequest(1, nonce, "Connect", "lab-profile", configured);
            Check(L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request), nonce).Protocol == configured);
            // The supervisor replaces the challenge and preserves the exact protocol.
            Check(L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request with { Challenge = forwardedNonce }), forwardedNonce).Protocol == configured);
            Reject(() => L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request), forwardedNonce));
            Reject(() => L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request with { Operation = "Status" }), nonce));
            if (configured != VpnProtocols.Kermaria)
            {
                Check(ActiveProtocolSelection.Decide(configured, null) == "protocol_mismatch");
                Reject(() => ActiveProtocolSelection.RequireImplemented(configured));
                Check(!ActiveConnectionPolicy.Retryable(new InvalidDataException("unsupported_protocol")));
            }
        }
        Check(ActiveProtocolSelection.Decide(VpnProtocols.Kermaria, null) == "accepted");
        ActiveProtocolSelection.RequireImplemented(VpnProtocols.Kermaria);
        Check(ActiveProtocolSelection.Decide(null, VpnProtocols.Ikev2) == "invalid_protocol");
        // A profile keeps its id but changes provider between IPC acceptance,
        // actual execution or reconnect: the original selection stays binding.
        string selected = VpnProtocols.Ikev2;
        foreach (string reloaded in new[] { VpnProtocols.Kermaria, VpnProtocols.WireGuard, VpnProtocols.L2tpIpsec, "auto" })
            Reject(() => ActiveProtocolSelection.RequireSelected(reloaded, selected));
        ActiveProtocolSelection.RequireSelected(VpnProtocols.Ikev2, selected);
        foreach (string unknown in new[] { "", "IKEv2", "l2tp", "pptp", "auto", "wireguard ", "../wg" })
        {
            Check(ActiveProtocolSelection.Decide(VpnProtocols.Kermaria, unknown) == "invalid_protocol");
            Reject(() => L3ActiveControlPipe.Parse(JsonSerializer.Serialize(new L3ActiveControlRequest(1, nonce, "Connect", "lab-profile", unknown)), nonce));
        }
        string legacy = JsonSerializer.Serialize(new L3ActiveControlRequest(1, nonce, "Connect", "lab-profile"));
        Check(L3ActiveControlPipe.Parse(legacy, nonce).Protocol is null);
        Reject(() => L3ActiveControlPipe.Parse(legacy[..^1] + ",\"Ignored\":1}", nonce));
        Reject(() => L3ActiveControlPipe.Parse(legacy[..^1] + ",\"Protocol\":null}", nonce));
        Reject(() => L3ActiveControlPipe.Parse(legacy[..^1] + ",\"Protocol\":\"ikev2\",\"Protocol\":\"kermaria\"}", nonce));
        Check(VpnProtocols.TransportMatches(VpnProtocols.Kermaria, "tls_tcp"));
        Check(!VpnProtocols.TransportMatches(VpnProtocols.WireGuard, "quic_udp"));
        var legacyProfile = new L3ActiveProfile("lab-profile", "LAB_ONLY", "020000000001", "020000000002", "192.0.2.1", "192.0.2.2", 1, 10, 1, "LAB_ONLY", "192.0.2.3", "192.0.2.4", 4433, "vpn.example", "lab", "hub", new string('A', 64), new string('B', 64));
        var serialized = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(legacyProfile))!.AsObject();
        serialized.Remove("Protocol");
        Check(serialized.Deserialize<L3ActiveProfile>()!.Protocol == VpnProtocols.Kermaria);
        Check(!JsonSerializer.Serialize(legacyProfile).Contains("HttpProxy", StringComparison.Ordinal));
        // Null endpoints are omitted from the current signed-profile serialization.
        Check(!JsonSerializer.Serialize(legacyProfile).Contains("TlsEndpoints", StringComparison.Ordinal));
        Check(InstalledPolicy.Hash(legacyProfile) == "72265E0923A147E3AAC9585BBE1C4CD0F558661AC3F4D071E7DC740A15AD5ED8");
        var proxied = legacyProfile with { HttpProxy = new ActiveHttpProxy("10.88.0.99", 8080) };
        Check(JsonSerializer.Deserialize<L3ActiveProfile>(JsonSerializer.Serialize(proxied)) == proxied);
        Check(InstalledPolicy.Hash(legacyProfile) != InstalledPolicy.Hash(proxied));
        Check(ActiveHttpProxy.Parse(null) is null);
        var tunnelLocal = System.Net.IPAddress.Parse("10.9.0.2");
        var tunnelPeer = System.Net.IPAddress.Parse("10.9.0.1");
        Reject(() => ActiveHttpProxy.ForProfile(new ActiveHttpProxy("10.9.0.2", 8080), tunnelLocal, tunnelPeer));
        Reject(() => ActiveHttpProxy.ForProfile(new ActiveHttpProxy("10.9.0.1", 8080), tunnelLocal, tunnelPeer));
        Check(ActiveHttpProxy.ForProfile(proxied.HttpProxy, tunnelLocal, tunnelPeer) is not null);
        foreach (var invalid in new[] { new ActiveHttpProxy("localhost", 8080), new ActiveHttpProxy("::1", 8080),
            new ActiveHttpProxy("0.0.0.0", 8080), new ActiveHttpProxy("127.0.0.1", 8080),
            new ActiveHttpProxy("224.0.0.1", 8080), new ActiveHttpProxy("192.0.2.99", 0) })
            Reject(() => ActiveHttpProxy.Parse(invalid));
        var network = new Kermaria.ManagedAdapters.NetworkSettings(Kermaria.ManagedAdapters.AddressMode.Assigned,
            ["10.9.0.2/30"], ["10.88.0.96/28"], []);
        Check(Kermaria.ManagedAdapters.ManagedSessionPolicy.CoversTransport(network, ManagedWintunSessions.Endpoints(proxied)));
        Check(ManagedWintunSessions.CarriesTransport(network, legacyProfile with { LocalIp = "10.9.0.2" }, proxied));
        Check(!ManagedWintunSessions.CarriesTransport(network, legacyProfile with { LocalIp = "10.9.0.2" }, legacyProfile));
        Check(!Kermaria.ManagedAdapters.ManagedSessionPolicy.CoversTransport(network, ManagedWintunSessions.Endpoints(legacyProfile)));
        var proof = new PolicyDecision(true, InstalledPolicy.Hash(legacyProfile), "fixture", DateTimeOffset.UtcNow);
        try { InstalledPolicy.RequireDecision(proxied, proof, proof.CheckedAt); throw new Exception("Proxy non lié à la politique"); }
        catch (UnauthorizedAccessException) { }
        try { InstalledPolicy.RequireDecision(legacyProfile with { Protocol = VpnProtocols.WireGuard }, proof, proof.CheckedAt); throw new Exception("Changement de protocole non lié à la politique"); }
        catch (UnauthorizedAccessException) { }
        Console.WriteLine("PASS : matrice des protocoles compilés, profil faisant autorité, conservation IPC, refus inconnus/doublons/null et absence de repli (tests locaux, aucun tunnel natif).");
    }
}
