using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Buffers.Binary;

// Side-effect-free fixtures only: no DPAPI, actual credentials, daemon or WFP.
internal static class MultiTunnelMigrationBoundaryTests
{
    internal static void Run()
    {
        const string document = """
            {"tunnel_id":"fixture-old","local_address":"192.0.2.10","wan_interface":"wan0",
             "remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev2",
             "authentication":{"type":"pre_shared_key","credential":"fixture-only"},
             "network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],
             "remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"},
             "local_ike_port":55424,"local_natt_port":55425}
            """;
        string hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(document)));
        string opaqueFixture = Convert.ToBase64String(Encoding.ASCII.GetBytes("not-a-real-secret"));
        var original = new WindowsLocalIpsecRuntime.Intent("fixture-old", hash, document, opaqueFixture, true, "fixture-org");
        var result = WindowsLocalIpsecRuntime.PreviewLegacyMigration(original, "fixture-org");
        if (result.SchemaVersion != 2 || result.Tunnels.Length != 1 || result.Tunnels[0] != original ||
            result.Tunnels[0].ConfigurationJson != document || result.Tunnels[0].ConfigurationSha256 != hash || result.Tunnels[0].Secret != opaqueFixture)
            throw new InvalidOperationException("legacy migration preview changed signed bytes or protected fixture");
        var disabled = original with { Enabled = false, Secret = null };
        if (WindowsLocalIpsecRuntime.PreviewLegacyMigration(disabled, "fixture-org").Tunnels.Single() != disabled)
            throw new InvalidOperationException("disabled legacy intent changed during review");
        foreach (var invalid in new[] {
            original with { ConfigurationSha256 = new string('0', 64) },
            original with { ConfigurationJson = document.Replace("55425", "55426") },
            original with { OrganizationId = "foreign-org" },
            original with { Enabled = true, Secret = null }
        })
        {
            try { _ = WindowsLocalIpsecRuntime.PreviewLegacyMigration(invalid, "fixture-org"); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("invalid legacy migration fixture accepted");
        }
        uint Number(string ip) => BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(ip).GetAddressBytes());
        bool Blocked(WindowsIkeIngressFence.BlockedIpv4Range[] ranges, string ip) =>
            ranges.Any(range => range.First <= Number(ip) && Number(ip) <= range.Last);
        var empty = WindowsIkeIngressFence.PreviewBlockedRanges([]);
        if (empty.Length != 1 || empty[0].First != 0 || empty[0].Last != uint.MaxValue)
            throw new InvalidOperationException("empty peer set must block every source");
        var peers = WindowsIkeIngressFence.PreviewBlockedRanges([IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.12")]);
        if (Blocked(peers, "192.0.2.10") || Blocked(peers, "192.0.2.12") ||
            !Blocked(peers, "192.0.2.9") || !Blocked(peers, "192.0.2.11") || !Blocked(peers, "192.0.2.13"))
            throw new InvalidOperationException("peer set complement failed");
        foreach (var invalidPeers in new[] {
            new[] { IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.10") },
            new[] { IPAddress.IPv6Loopback }, new[] { IPAddress.Any },
            Enumerable.Range(1, 65).Select(index => IPAddress.Parse($"10.0.0.{index}")).ToArray()
        })
        {
            try { _ = WindowsIkeIngressFence.PreviewBlockedRanges(invalidPeers); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("invalid peer set accepted");
        }
    }
}
