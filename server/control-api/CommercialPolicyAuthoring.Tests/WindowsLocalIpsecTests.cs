using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Net;
using Kermaria.NetworkAccess;

internal static class WindowsLocalIpsecTests
{
    internal static void Run()
    {
        MultiTunnelMigrationBoundaryTests.Run();
        WindowsLocalIpsecRuntime.Profile Parse(string local, string remote, string version = "ikev1", string profile = "{\"mode\":\"auto\"}", bool allowIkev2 = false, string extra = "", bool nat = true)
        {
            string json = $$"""
                {
                  "tunnel_id": "fixture", "local_address": "192.0.2.10", "wan_interface": "Ethernet",
                  "remote_endpoint": "203.0.113.10", "ike_version": "{{version}}", "request_id_base": 100,
                  "authentication": { "type": "pre_shared_key", "credential": "fixture-psk" },
                  "network": { "mode": "policy_based" },
                  "local_subnets": ["{{local}}"], "remote_subnets": ["{{remote}}"],
                  "profile": {{profile}}{{extra}}
                }
                """;
            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
            return WindowsLocalIpsecRuntime.Parse(new("fixture", digest, json, null, true), initiateOnNatPort: nat, allowIkev2: allowIkev2);
        }
        void Check(bool condition, string name)
        {
            if (!condition) throw new InvalidOperationException(name);
        }
        void Reject(string local, string remote, string reason)
        {
            try { _ = Parse(local, remote); }
            catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == reason) { return; }
            throw new InvalidOperationException($"Windows accepted an invalid prefix: {local}");
        }

        var host = Parse("192.0.2.10/32", "198.51.100.0/24");
        var bindingAddress = IPAddress.Parse("10.0.0.1");
        Check(WindowsPackagedSiteDaemon.HasListenerConflict([new WindowsUdpEndpointOwner(IPAddress.Any, 55424, 1)], bindingAddress, 55424, 55425), "wildcard IKE collision missed");
        Check(WindowsPackagedSiteDaemon.HasListenerConflict([new WindowsUdpEndpointOwner(IPAddress.IPv6Any, 55425, 1)], bindingAddress, 55424, 55425), "IPv6 wildcard NAT-T collision missed");
        Check(WindowsPackagedSiteDaemon.HasListenerConflict([new WindowsUdpEndpointOwner(bindingAddress, 55425, 1)], bindingAddress, 55424, 55425), "local NAT-T collision missed");
        Check(!WindowsPackagedSiteDaemon.HasListenerConflict([new WindowsUdpEndpointOwner(IPAddress.Any, 4500, 1)], bindingAddress, 55424, 55425), "unrelated IKEEXT port incorrectly rejected");
        string renderedDaemon = WindowsPackagedSiteDaemon.DaemonConfiguration(bindingAddress, 55424, 55425, "unix://C:/fixture/vici.sock");
        Check(renderedDaemon.Contains("port = 55424") && renderedDaemon.Contains("port_nat_t = 55425") && renderedDaemon.Contains("isolated_probe = yes") && renderedDaemon.Contains("private_bind_address = 10.0.0.1"), "daemon port or isolation configuration changed");
        Check(host.LocalIkePort == 500 && host.LocalNatTPort == 4500 && host.Connections.Contains("remote_port = 4500"), "legacy ports changed");
        var alternateNat = Parse("192.0.2.10/32", "198.51.100.0/24", allowIkev2: true, extra: ",\"local_ike_port\":55424,\"local_natt_port\":55425");
        Check(alternateNat.LocalIkePort == 55424 && alternateNat.LocalNatTPort == 55425 && alternateNat.Connections.Contains("local_port = 55425") && alternateNat.Connections.Contains("remote_port = 4500"), "NAT-T source and destination confused");
        var alternateIke = Parse("192.0.2.10/32", "198.51.100.0/24", allowIkev2: true, extra: ",\"local_ike_port\":55424,\"local_natt_port\":55425", nat: false);
        Check(alternateIke.Connections.Contains("local_port = 55424") && !alternateIke.Connections.Contains("remote_port = 55424"), "IKE source port missing");
        foreach (var ports in new[] { ",\"local_ike_port\":0", ",\"local_ike_port\":4500", ",\"local_natt_port\":500", ",\"local_ike_port\":4500,\"local_natt_port\":55425", ",\"local_ike_port\":55424,\"local_natt_port\":500", ",\"local_ike_port\":65536", ",\"local_natt_port\":\"bad\"" })
        {
            try { _ = Parse("192.0.2.10/32", "198.51.100.0/24", allowIkev2: true, extra: ports); throw new InvalidOperationException("invalid ports accepted"); }
            catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == "windows_ipsec_local_ports_invalid") { }
        }
        try { _ = Parse("192.0.2.10/32", "198.51.100.0/24", extra: ",\"local_ike_port\":55424"); throw new InvalidOperationException("legacy custom ports accepted"); }
        catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == "windows_ipsec_local_ports_require_packaged_engine") { }
        Check(!host.RequiresForwarding && host.Child == "kvp-fixture-net-1" &&
            host.Connections.Contains("local_ts = 192.0.2.10/32"), "Original host tunnel changed");
        var network = Parse("192.0.2.0/24", "198.51.100.0/24");
        var ikev2 = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2", allowIkev2: true);
        Check(ikev2.Child == "kvp-fixture-net" && ikev2.Connections.Contains("version = 2") &&
            ikev2.Connections.Contains("proposals = aes256gcm16-prfsha256-ecp256") &&
            ikev2.Connections.Contains("esp_proposals = aes256gcm16-ecp256") && ikev2.Connections.Contains("rekey_time = 3240s") &&
            !ikev2.Connections.Contains("rand_time = 0s"), "IKEv2 auto proposal or child mismatch");
        try { _ = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2"); throw new InvalidOperationException("legacy IKEv2 accepted"); }
        catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == "windows_ipsec_profile_unsupported") { }
        const string manualV2 = "{\"mode\":\"manual\",\"ike_cipher\":\"aes128\",\"ike_integrity\":\"sha384\",\"ike_group\":\"modp3072\",\"ike_lifetime_seconds\":28800,\"esp_cipher\":\"aes256\",\"esp_integrity\":\"sha256\",\"esp_pfs_group\":\"ecp384\",\"esp_lifetime_seconds\":3600}";
        var ikev2Manual = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2", manualV2, true);
        Check(ikev2Manual.Connections.Contains("proposals = aes128-sha384-prfsha384-modp3072") &&
            ikev2Manual.Connections.Contains("esp_proposals = aes256-sha256-ecp384"), "IKEv2 manual proposals mismatch");
        try { _ = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2", manualV2.Replace("sha384", "sha1"), true); throw new InvalidOperationException("IKEv2 SHA1 accepted"); }
        catch (InvalidDataException) { }
        try { _ = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2", manualV2.Replace("sha256", "sha1"), true); throw new InvalidOperationException("IKEv2 ESP SHA1 accepted"); }
        catch (InvalidDataException) { }
        try { _ = Parse("192.0.2.0/24", "198.51.100.0/24", "ikev2", manualV2.Replace("sha256", "sha384"), true); throw new InvalidOperationException("WFP ESP SHA384 accepted"); }
        catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == "windows_ipsec_esp_integrity_unsupported") { }
        const string certificateDocument = "{\"tunnel_id\":\"fixture\",\"ike_version\":\"ikev2\",\"network\":{\"mode\":\"policy_based\"},\"authentication\":{\"type\":\"certificate\",\"certificate\":\"fixture.crt\",\"remote_ca\":\"fixture-ca.crt\"}}";
        string certificateDigest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(certificateDocument)));
        try { _ = WindowsLocalIpsecRuntime.Parse(new("fixture", certificateDigest, certificateDocument, null, true), allowIkev2: true); throw new InvalidOperationException("unimplemented IKEv2 certificate mode accepted"); }
        catch (WindowsLocalIpsecRuntime.Refusal failure) when (failure.Code == "windows_ipsec_profile_unsupported") { }
        Check(WindowsLocalIpsecRuntime.InitiationArguments(network).SequenceEqual(new[] { "--initiate", "--ike", "kvp-fixture", "--child", "kvp-fixture-net-1", "--timeout", "5" }), "initiation must select both the parent and child");
        Check(network.RequiresForwarding && network.Connections.Contains("local_ts = 192.0.2.0/24") &&
            network.Connections.Contains("remote_ts = 198.51.100.0/24"), "Network selectors were narrowed");
        Reject("192.0.2.10/24", "198.51.100.0/24", "windows_ipsec_selector_invalid");
        Reject("192.0.2.0/24", "192.0.2.128/25", "windows_ipsec_selectors_overlap");
        Reject("0.0.0.0/0", "198.51.100.0/24", "windows_ipsec_selector_invalid");

        string Sa(string local) => $"""
            kvp-fixture: #1, ESTABLISHED, IKEv1, example
              kvp-fixture-net-1: #1, reqid 100, INSTALLED, TUNNEL-in-UDP, ESP
                installed 19s ago
                in  12345678,    100 bytes,     2 packets
                out 87654321,    200 bytes,     3 packets
                local  {local}
                remote 198.51.100.0/24
            """;
        string SaV2 = Sa("192.0.2.0/24").Replace("IKEv1", "IKEv2").Replace("kvp-fixture-net-1", "kvp-fixture-net");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2, ikev2, true) == "established", "IKEv2 established child not observed");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("IKEv2", "IKEv1"), ikev2, true) == "partial", "wrong IKE version falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("198.51.100.0/24", "198.51.100.1/32"), ikev2, true) != "established", "narrowed IKEv2 selector falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("reqid 100", "reqid 101"), ikev2, true) != "established", "wrong IKEv2 reqid falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("reqid 100, ", ""), ikev2, true) != "established", "missing IKEv2 reqid falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("reqid 100,", "reqid 100, reqid 100,"), ikev2, true) != "established", "duplicate IKEv2 reqid falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(SaV2.Replace("kvp-fixture-net:", "kvp-foreign-net:"), ikev2, true) != "established", "foreign IKEv2 child falsely established");
        Check(WindowsLocalIpsecRuntime.Observe("", ikev2, true) == "negotiating", "IKEv2 without an association falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(Sa("192.0.2.0/24"), network, true) == "established",
            "Exact subnet not observed as established");
        string exactSa = Sa("192.0.2.0/24");
        string sourceSa = """
            kvp-fixture: #1, ESTABLISHED, IKEv1, aabb_i* ccdd_r
              local  'local.example' @ 192.0.2.10[500]
              remote 'peer.example' @ 203.0.113.10[500]
              AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048
              established 20s ago, reauth in 400s, expires in 500s
              kvp-fixture-net-1: #2, reqid 100, INSTALLED, TUNNEL-in-UDP, ESP:AES_CBC-256/HMAC_SHA2_256_128/MODP_2048
                installed 19s ago, rekeying in 3500s, expires in 3900s
                in  12345678,    100 bytes,     2 packets,     1s ago
                out 87654321,    200 bytes,     3 packets
                local  192.0.2.0/24
                remote 198.51.100.0/24
            """;
        Check(WindowsLocalIpsecRuntime.Observe(sourceSa, network, false) == "established", "source-format CHILD lifetime rejected");
        foreach (string duration in new[] { "installed 0s ago", "installed 19s ago, rekeying in 3500s", "installed 19s ago, expires in 3900s", "installed 19s ago, rekeying in 3500s, expires in 3900s", "installed 19s ago, rekeying in -1s, expires in -2s" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("installed 19s ago, rekeying in 3500s, expires in 3900s", duration), network, false) == "established", "valid CHILD lifetime rejected");
        foreach (string cpu in new[] { "0", "7", "4294967294", "-" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("reqid 100, INSTALLED", "reqid 100, cpu " + cpu + ", INSTALLED"), network, false) == "established", "valid CHILD cpu rejected");
        foreach (string bad in new[] { "installed 19 ago", "installed -1s ago", "installed 019s ago", "installed 19s ago, rekeying in -0s", "installed 19s ago, expires in 1s, rekeying in 2s", "installed 19s ago, rekeying in 2s, rekeying in 3s", "installed 18446744073709551616s ago", "installed 19s ago junk" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("installed 19s ago, rekeying in 3500s, expires in 3900s", bad), network, false) == "unavailable", "malformed CHILD lifetime accepted");
        Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("installed 19s ago, rekeying in 3500s, expires in 3900s", "installed 19s ago\n    installed 20s ago"), network, false) == "unavailable", "duplicate CHILD lifetime accepted");
        foreach (string cpu in new[] { "", "-1", "+1", "01", "4294967295", "4294967296", "1, cpu 2", "abc" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("reqid 100, INSTALLED", "reqid 100, cpu " + cpu + ", INSTALLED"), network, false) == "unavailable", "malformed CHILD cpu accepted");
        foreach (string row in new[] { "installed 19s ago, rekeying in 3500s, expires in 3900s", "in  12345678,    100 bytes,     2 packets,     1s ago", "out 87654321,    200 bytes,     3 packets", "local  192.0.2.0/24", "remote 198.51.100.0/24" })
        {
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace(row, ""), network, false) == "unavailable", "truncated installed CHILD accepted");
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace(row, row + "\n    " + row), network, false) == "unavailable", "duplicate CHILD field accepted");
        }
        foreach (string row in new[] { "in  00000000, 1 bytes, 1 packets", "in  12345678, x bytes, 1 packets", "in  12345678, 18446744073709551616 bytes, 1 packets", "in  12345678, 1 bytes, 18446744073709551616 packets", "in  12345678, 1 bytes, 1 packets, 18446744073709551616s ago", "in  12345678, 1 bytes, 1 packets, 1s ago trailing" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("in  12345678,    100 bytes,     2 packets,     1s ago", row), network, false) == "unavailable", "invalid incoming CHILD statistic accepted");
        foreach (string row in new[] { "out 00000000, 1 bytes, 1 packets", "out 87654321, 18446744073709551616 bytes, 1 packets", "out 87654321, 1 bytes, 18446744073709551616 packets" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("out 87654321,    200 bytes,     3 packets", row), network, false) == "unavailable", "invalid outgoing CHILD statistic accepted");
        Check(!WindowsLocalIpsecRuntime.MayInitiateForObservation(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("out 87654321,    200 bytes,     3 packets", ""), network, false)), "truncated CHILD triggered initiation");
        foreach (string row in new[] { "in  12345678/1234 (0x12345678/0xffffffff|0x00000001),      0 bytes,     0 packets", "in  12345678 (-|0x00000001), 18446744073709551615 bytes, 18446744073709551615 packets, 18446744073709551615s ago" })
            Check(WindowsLocalIpsecRuntime.Observe(sourceSa.Replace("in  12345678,    100 bytes,     2 packets,     1s ago", row), network, false) == "established", "valid source-format CHILD statistic rejected");
        foreach (var ambiguous in new[] {
            exactSa + "\n" + exactSa,
            exactSa + "\n  kvp-fixture-net-1: #2, reqid 100, INSTALLED, TUNNEL, ESP\n    local  192.0.2.0/24\n    remote 198.51.100.0/24",
            exactSa + "\n    local  192.0.2.128/25",
            exactSa + "\n    remote 198.51.100.128/25",
            exactSa.Replace("ESTABLISHED, IKEv1", "REKEYING, IKEv1"),
            exactSa.Replace("INSTALLED, TUNNEL", "REKEYING, TUNNEL"),
            exactSa.Replace("#1, ESTABLISHED", "#0, ESTABLISHED"),
            exactSa.Replace("#1, reqid", "#0, reqid"),
            exactSa + "\n    remote 198.51.100.0/24",
            exactSa + "\n  kvp-fixture-net-1: broken",
            exactSa + "\nmalformed diagnostic output"
        }) {
            string value = WindowsLocalIpsecRuntime.Observe(ambiguous, network, false);
            Check(value is not ("established" or "inactive"), "ambiguous or malformed SA asserted a definite state");
        }
        Check(WindowsLocalIpsecRuntime.Observe("malformed output", network, false) == "unavailable", "malformed output falsely inactive");
        Check(WindowsLocalIpsecRuntime.Observe("  kvp-fixture-net-1: #1, reqid 100, INSTALLED, TUNNEL, ESP", network, false) == "unavailable", "orphan child falsely inactive");
        Check(WindowsLocalIpsecRuntime.Observe("kvp-other: #2, ESTABLISHED, IKEv1, example\n  kvp-fixture-net-1: #1, reqid 100, INSTALLED, TUNNEL, ESP", network, false) == "unavailable", "target child under foreign IKE falsely inactive");
        Check(WindowsLocalIpsecRuntime.Observe(exactSa.Replace("reqid 100,", "unexpected, reqid 100,"), network, false) != "established", "malformed child header falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(exactSa, network, false) == "established", "disabled intent hid an observed live SA");
        foreach (var state in new[] { "unavailable", "established", "unknown" })
            Check(!WindowsLocalIpsecRuntime.MayInitiateForObservation(state), "ambiguous or active observation triggered initiation");
        foreach (var state in new[] { "inactive", "negotiating", "partial" })
            Check(WindowsLocalIpsecRuntime.MayInitiateForObservation(state), "known incomplete observation blocked initiation");
        Check(WindowsLocalIpsecRuntime.Observe("", network, false) == "inactive", "empty complete response not inactive");
        Check(WindowsLocalIpsecRuntime.Observe(Sa("192.0.2.0/24").Replace("reqid 100", "reqid 101"), network, true) == "partial",
            "wrong IKEv1 reqid falsely established");
        Check(WindowsLocalIpsecRuntime.Observe(Sa("192.0.2.10/32"), network, true) == "partial",
            "Narrowed child falsely reported as established for the subnet");
        string unrelatedAssociation = """
            kvp-fixture: #1, ESTABLISHED, IKEv1, example
            kvp-other: #2, ESTABLISHED, IKEv1, example
              kvp-fixture-net-1: #2, reqid 100, INSTALLED, TUNNEL, ESP
                local  192.0.2.0/24
                remote 198.51.100.0/24
            """;
        Check(WindowsLocalIpsecRuntime.Observe(unrelatedAssociation, network, true) != "established",
            "Child under another IKE association falsely reported as established");
        string unrelatedChild = """
            kvp-fixture: #1, ESTABLISHED, IKEv1, example
              kvp-fixture-net-1: #1, reqid 100, INSTALLED, TUNNEL, ESP
                local  192.0.2.0/24
              unrelated-child: #2, reqid 101, INSTALLED, TUNNEL, ESP
                remote 198.51.100.0/24
            """;
        Check(WindowsLocalIpsecRuntime.Observe(unrelatedChild, network, true) != "established",
            "Selectors from different children falsely reported as established");
        Check(WindowsLocalIpsecRuntime.Observe(Sa("192.0.2.0/24") + "\nkvp-other: #2, ESTABLISHED, IKEv1, example\n", network, true) == "established",
            "An unrelated following IKE association hid an established child");
        Check(WindowsLocalIpsecRuntime.Observe("kvp-fixture: #1, ESTABLISHED, IKEv1, example\nkvp-other: #2, ESTABLISHED, IKEv1, example\n", network, false) == "partial",
            "An unrelated following association hid the matching IKE association");
        var journal = new WindowsLocalIpsecRuntime.SiteJournal("fixture", new string('a', 64), "kvp-s2s-" + new string('b', 32), "ike-0123456789.sock", "prepared");
        foreach (string phase in new[] { "prepared", "secret_loading", "secret_loaded", "connection_loading", "active", "withdrawing", "withdrawn" })
            Check(WindowsLocalIpsecRuntime.ValidJournal(journal with { Phase = phase }), "valid journal phase");
        Check(!WindowsLocalIpsecRuntime.ValidJournal(journal with { Phase = "unknown" }), "unknown journal phase accepted");
        Check(!WindowsLocalIpsecRuntime.ValidJournal(journal with { SecretId = "foreign-key" }), "foreign secret ID accepted");
        Check(!WindowsLocalIpsecRuntime.ValidJournal(journal with { Generation = "../ike-0123456789.sock" }), "untrusted daemon generation accepted");
        Check(!WindowsLocalIpsecRuntime.ValidJournal(journal with { ConfigurationSha256 = new string('A', 64) }), "invalid journal digest accepted");
        const string migrationDocument = """
            { "tunnel_id":"fixture", "local_address":"192.0.2.10", "wan_interface":"wan0", "remote_endpoint":"203.0.113.10",
              "request_id_base":100, "ike_version":"ikev1", "authentication":{"type":"pre_shared_key","credential":"fixture-ref"},
              "network":{"mode":"policy_based"}, "local_subnets":["192.0.2.0/24"], "remote_subnets":["198.51.100.0/24"], "profile":{"mode":"auto"} }
            """;
        string migrationHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(migrationDocument)));
        string protectedFixture = Convert.ToBase64String(new byte[] { 1, 2, 3, 4 });
        var oldIntent = new WindowsLocalIpsecRuntime.Intent("fixture", migrationHash, migrationDocument, protectedFixture, true);
        var emptyPreview = WindowsLocalIpsecRuntime.PreviewLegacyMigration(null, null);
        Check(emptyPreview.SchemaVersion == 2 && emptyPreview.Tunnels.Length == 0, "empty installation migration created objects");
        var preview = WindowsLocalIpsecRuntime.PreviewLegacyMigration(oldIntent, "fixture-org");
        Check(preview.SchemaVersion == 2 && preview.Tunnels.Length == 1 && preview.Tunnels[0].OrganizationId == "fixture-org" &&
            preview.Tunnels[0].ConfigurationJson == migrationDocument && preview.Tunnels[0].ConfigurationSha256 == migrationHash &&
            preview.Tunnels[0].Secret == protectedFixture && preview.Tunnels[0].Enabled, "legacy migration changed protected state");
        var serialization = new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };
        byte[] previewBytes = JsonSerializer.SerializeToUtf8Bytes(preview, serialization);
        var roundTrip = JsonSerializer.Deserialize<WindowsLocalIpsecRuntime.MultiIntentState>(previewBytes, serialization);
        Check(roundTrip is { SchemaVersion: 2, Tunnels.Length: 1 } && roundTrip.Tunnels[0] == preview.Tunnels[0], "migration serialization lost intent fields");
        var disabledPreview = WindowsLocalIpsecRuntime.PreviewLegacyMigration(oldIntent with { Enabled = false, Secret = null }, "fixture-org");
        Check(!disabledPreview.Tunnels[0].Enabled && disabledPreview.Tunnels[0].Secret is null, "disabled intent changed during migration");
        foreach (var invalid in new[] {
            (oldIntent with { OrganizationId = "other-org" }, "fixture-org"), (oldIntent, (string?)null),
            (oldIntent with { Secret = null }, "fixture-org"), (oldIntent with { Secret = "not base64" }, "fixture-org"),
            (oldIntent with { Secret = new string('A', 21849) }, "fixture-org"), (oldIntent with { Secret = "" }, "fixture-org"),
            (oldIntent with { ConfigurationJson = new string('a', 16385) }, "fixture-org"),
            (oldIntent with { ConfigurationJson = "{}" }, "fixture-org") })
        {
            try { _ = WindowsLocalIpsecRuntime.PreviewLegacyMigration(invalid.Item1, invalid.Item2); throw new InvalidOperationException("invalid migration accepted"); }
            catch (InvalidDataException) { }
        }
        Check(WindowsLocalIpsecRuntime.MayStartSiteJournal(null, journal.Generation), "fresh daemon journal refused");
        Check(!WindowsLocalIpsecRuntime.MayStartSiteJournal(journal with { Phase = "active" }, journal.Generation), "active generation reused");
        Check(!WindowsLocalIpsecRuntime.MayStartSiteJournal(journal with { Phase = "connection_loading" }, journal.Generation), "uncertain generation reused");
        Check(WindowsLocalIpsecRuntime.MayStartSiteJournal(journal with { Phase = "withdrawn" }, journal.Generation), "withdrawn generation refused");
        Check(WindowsLocalIpsecRuntime.MayStartSiteJournal(journal with { Phase = "active" }, "ike-abcdefghij.sock") == false, "non-hex generation accepted");
        Check(WindowsLocalIpsecRuntime.MayStartSiteJournal(journal with { Phase = "active" }, "ike-abcdef1234.sock"), "fresh owned daemon generation refused");
        string fixtureDocument = "{\"fixture\":true}";
        var fixtureJournal = journal with { ConfigurationSha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(fixtureDocument))) };
        var fixtureIntent = new WindowsLocalIpsecRuntime.Intent("fixture", fixtureJournal.ConfigurationSha256, fixtureDocument, null, true);
        byte[] fixtureKey = Encoding.UTF8.GetBytes("synthetic-key");
        byte[] frame = WindowsLocalIpsecRuntime.EncodeSiteHelperRequest(fixtureIntent, fixtureJournal, "load_secret", true, fixtureKey);
        int metadataLength = checked((int)System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(frame));
        using (var request = JsonDocument.Parse(frame.AsMemory(4, metadataLength)))
        {
            Check(request.RootElement.GetProperty("operation").GetString() == "load_secret" && request.RootElement.GetProperty("secretId").GetString() == fixtureJournal.SecretId &&
                request.RootElement.GetProperty("initiateOnNatPort").GetBoolean(), "helper metadata contract");
            Check(!Encoding.UTF8.GetString(frame, 4, metadataLength).Contains("synthetic-key"), "PSK leaked into metadata");
        }
        Check(frame.AsSpan(4 + metadataLength).SequenceEqual(fixtureKey), "helper binary PSK framing");
        CryptographicOperations.ZeroMemory(frame); CryptographicOperations.ZeroMemory(fixtureKey);
        foreach (var invalid in new[] { ("load_secret", (byte[]?)null), ("load_connection", new byte[] { 1 }), ("unknown", (byte[]?)null) })
        {
            try { _ = WindowsLocalIpsecRuntime.EncodeSiteHelperRequest(fixtureIntent, fixtureJournal, invalid.Item1, false, invalid.Item2); throw new InvalidOperationException("invalid helper frame accepted"); }
            catch (InvalidDataException) { }
        }
        try { _ = WindowsLocalIpsecRuntime.EncodeSiteHelperRequest(fixtureIntent with { ConfigurationJson = "{}" }, fixtureJournal, "load_connection", false, null); throw new InvalidOperationException("modified configuration accepted"); }
        catch (InvalidDataException) { }
        foreach (string failure in new[] { "none", "prepared", "secret_loading", "load_secret", "secret_loaded", "connection_loading", "load_connection", "active" })
        {
            var trace = new List<string>(); int rollbacks = 0;
            try
            {
                WindowsLocalIpsecRuntime.StageSiteJournal(journal,
                    entry => { trace.Add(entry.Phase); if (failure == entry.Phase) throw new IOException("fixture persist failure"); },
                    (entry, operation) => { trace.Add(operation); if (failure == operation) throw new IOException("fixture helper failure"); return Task.CompletedTask; },
                    () => rollbacks++).GetAwaiter().GetResult();
                Check(failure == "none" && rollbacks == 0 && trace.SequenceEqual(new[] { "prepared", "secret_loading", "load_secret", "secret_loaded", "connection_loading", "load_connection", "active" }), "incorrect successful staging");
            }
            catch (IOException)
            {
                Check(failure != "none" && rollbacks == 1 && trace[^1] == failure, "failure did not stop and roll back staging");
            }
        }
        try
        {
            WindowsLocalIpsecRuntime.StageSiteJournal(journal, _ => throw new IOException("fixture write"), (_, _) => Task.CompletedTask,
                () => throw new IOException("fixture stop")).GetAwaiter().GetResult();
            throw new InvalidOperationException("failed rollback reported success");
        }
        catch (IOException error) { Check(error.Message == "Site IPsec rollback unconfirmed.", "rollback failure hidden"); }
        foreach (string failure in new[] { "none", "withdrawing", "withdraw_connection", "withdraw_secret", "withdrawn" })
        {
            var trace = new List<string>(); int stops = 0;
            try
            {
                WindowsLocalIpsecRuntime.WithdrawSiteJournal(journal with { Phase = "active" },
                    entry => { trace.Add(entry.Phase); if (failure == entry.Phase) throw new IOException("fixture persist failure"); },
                    (entry, operation) => { trace.Add(operation); if (failure == operation) throw new IOException("fixture helper failure"); return Task.CompletedTask; },
                    () => stops++).GetAwaiter().GetResult();
                Check(failure == "none" && stops == 1 && trace.SequenceEqual(new[] { "withdrawing", "withdraw_connection", "withdraw_secret", "withdrawn" }), "incorrect successful withdrawal");
            }
            catch (IOException) { Check(failure != "none" && stops == 1 && trace[^1] == failure, "withdrawal failure did not stop daemon"); }
        }
        string helperPath = "native-gateway/kvp-ipsec.exe", helperHash = new('a', 64);
        string entry = $$"""{"path":"{{helperPath}}","sha256":"{{helperHash}}"}""";
        using (var manifest = JsonDocument.Parse("{\"files\":[" + entry + "]}"))
        {
            Check(EngineProvisionApi.PinnedSiteAssetHash(manifest.RootElement, helperPath) == helperHash, "signed manifest helper pin");
            try { _ = EngineProvisionApi.PinnedSiteAssetHash(manifest.RootElement, "../kvp-ipsec.exe"); throw new InvalidOperationException("untrusted asset path accepted"); }
            catch (InvalidDataException) { }
        }
        foreach (string entries in new[] { "", entry + "," + entry, entry.Replace(helperHash, "not-a-hash") })
        {
            using var manifest = JsonDocument.Parse("{\"files\":[" + entries + "]}");
            try { _ = EngineProvisionApi.PinnedSiteAssetHash(manifest.RootElement, helperPath); throw new InvalidOperationException("invalid helper manifest accepted"); }
            catch (InvalidDataException) { }
        }
        Console.WriteLine("Windows IPsec subnet fixtures passed");
    }
}
