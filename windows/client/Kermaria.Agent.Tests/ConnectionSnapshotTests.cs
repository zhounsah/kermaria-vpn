using System.Text.Json;
using Kermaria.Agent;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class ConnectionSnapshotTests
{
    internal static void Run()
    {
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Connection snapshot check {checks} failed"); }
        void Reject(Action action)
        {
            checks++;
            try { action(); } catch (InvalidDataException) { return; }
            throw new Exception($"Connection snapshot refusal {checks} missing");
        }
        var profile = new L3ActiveProfile("p", "Fixture", "020000000001", "", "", "", 1, 10, 1,
            "test-adapter", "192.0.2.1", "192.0.2.2", 443, "vpn.example.test", "org", "hub",
            new string('A', 64), "", Authentication: "DirectoryPassword", EthernetDhcp: true);
        string hash = InstalledPolicy.Hash(profile), challenge = new('C', 64);
        var adapter = Guid.NewGuid();
        string json = ActiveProtocol.Request("Connect", challenge, profile.Id, VpnProtocols.Kermaria,
            layer: 2, username: "fixture", protectedPassword: [1, 2, 3], ethernetAdapter: adapter, expectedProfileHash: hash);
        var request = L3ActiveControlPipe.Parse(json, challenge);
        Check(request.ExpectedProfileHash == hash && request.Layer == 2 && request.EthernetAdapter == adapter);
        Check(request.Credentials?.Username == "fixture");
        // Exercise exact supervisor reserialization, with a fresh tunnel challenge.
        string nextChallenge = new('D', 64);
        var forwarded = L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request with { Challenge = nextChallenge }), nextChallenge);
        Check(forwarded.ExpectedProfileHash == hash && forwarded.Credentials?.ProtectedPassword.SequenceEqual(new byte[] { 1, 2, 3 }) == true);
        InstalledPolicy.RequireSnapshot(profile, forwarded.ExpectedProfileHash); checks++;
        Check(InstalledPolicy.MatchesSnapshot(hash, hash.ToLowerInvariant()));
        foreach (var changed in new[] { profile with { ServerName = "other.example.test" },
            profile with { TransportRemoteIp = "192.0.2.3" }, profile with { Organization = "other" },
            profile with { Hub = "other" }, profile with { Authentication = "CommercialCertificate" },
            profile with { RootSha256 = new string('B', 64) }, profile with { Revision = 2 },
            profile with { TlsServerCertificateSha256 = new string('E', 64) } })
            Reject(() => InstalledPolicy.RequireSnapshot(changed, hash));
        Reject(() => InstalledPolicy.RequireSnapshot(profile, "bad"));
        Check(!InstalledPolicy.MatchesSnapshot(null, hash));
        var displayed = new ClientConnectionProfile(profile.Id, profile.DisplayName, profile.ServerName, profile.Organization,
            "", [], "DirectoryPassword", profile.Protocol, profile.Hub, true, hash);
        Check(InstalledPolicy.ConnectionSnapshotMatches(displayed, hash));
        Check(!InstalledPolicy.ConnectionSnapshotMatches(displayed, null));
        Check(!InstalledPolicy.ConnectionSnapshotMatches(displayed with { ProfileHash = new string('E', 64) }, hash));
        Check(!InstalledPolicy.ConnectionSnapshotMatches(displayed with { Authentication = "CommercialCertificate" }, null));
        Check(InstalledPolicy.ConnectionSnapshotMatches(displayed with { Authentication = "Certificate", ProfileHash = null }, null));
        Check(!InstalledPolicy.ConnectionSnapshotMatches(null, hash));
        Check(!ActiveConnectionPolicy.Retryable(new InvalidDataException("profile changed")));

        foreach (string invalid in new[] { "", "bad", new string('A', 63), new string('G', 64) })
        {
            Reject(() => ActiveProtocol.Request("Connect", challenge, "p", expectedProfileHash: invalid));
            Reject(() => L3ActiveControlPipe.Parse(JsonSerializer.Serialize(request with { ExpectedProfileHash = invalid }), challenge));
        }
        Reject(() => ActiveProtocol.Request("Status", challenge, null, expectedProfileHash: hash));
        Reject(() => L3ActiveControlPipe.Parse(JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = "Status", ExpectedProfileHash = hash }), challenge));
        var legacy = L3ActiveControlPipe.Parse(ActiveProtocol.Request("Connect", challenge, "p"), challenge);
        Check(legacy.ExpectedProfileHash is null);
        var historical = profile with { Authentication = null, EthernetDhcp = false };
        InstalledPolicy.RequireSnapshot(historical, null); checks++;
        // An old request can pass preflight for a historical profile, then race
        // an administrator replacing that same ID before the worker reads it.
        Check(InstalledPolicy.ConnectionSnapshotMatches(displayed with { Authentication = "Certificate", ProfileHash = null }, null));
        Reject(() => InstalledPolicy.RequireSnapshot(profile, null));
        Reject(() => InstalledPolicy.RequireSnapshot(profile with { Authentication = "CommercialCertificate" }, null));
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Idle", "profile_changed", null)), "Connect").State == "Idle");
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Idle", "profile_changed", null)), "Status"));
        var staleSnapshot = new VpnSessionSnapshot(VpnSessionContract.Schema, Guid.NewGuid(), "Faulted",
            VpnProtocols.Kermaria, "p", null, DateTimeOffset.UtcNow, null, "profile_outdated");
        var staleReply = new Response(1, "ACTIVE_CANDIDATE", "Faulted", "accepted", null, Session: staleSnapshot);
        string? guidance = ActiveProtocol.StaleProfileMessage(ActiveProtocol.Parse(JsonSerializer.Serialize(staleReply), "SessionStatus"), "p");
        Check(guidance == ActiveProtocol.StaleProfileMessageForDisplay());
        Check(ActiveProtocol.StaleProfileMessage(staleReply, "other") is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply, null) is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply with { State = "Connecting" }, "p") is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply with { Result = "access_denied" }, "p") is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply with { Session = staleSnapshot with { State = "Connecting" } }, "p") is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply with { Session = staleSnapshot with { DisconnectReason = "authentication_or_security_failure" } }, "p") is null);
        Check(ActiveProtocol.StaleProfileMessage(staleReply with { Session = staleSnapshot with { DisconnectReason = "unknown" } }, "p") is null);
        Check(guidance is not null && !guidance.Contains("org1") && !guidance.Contains("S-1-") && !guidance.Contains("fixture-secret"));
        Console.WriteLine($"PASS : {checks} UI/supervisor/agent snapshot checks, same-ID target replacement refused, no downgrade retry; fixtures without IPC or VPN.");
    }
}
