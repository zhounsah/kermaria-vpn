using System.Security.Cryptography;
using System.Text;

internal static class WindowsLocalIpsecTests
{
    internal static void Run()
    {
        WindowsLocalIpsecRuntime.Profile Parse(string local, string remote)
        {
            string json = $$"""
                {
                  "tunnel_id": "fixture", "local_address": "192.0.2.10", "wan_interface": "Ethernet",
                  "remote_endpoint": "203.0.113.10", "ike_version": "ikev1", "request_id_base": 100,
                  "authentication": { "type": "pre_shared_key", "credential": "fixture-psk" },
                  "network": { "mode": "policy_based" },
                  "local_subnets": ["{{local}}"], "remote_subnets": ["{{remote}}"],
                  "profile": { "mode": "auto" }
                }
                """;
            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
            return WindowsLocalIpsecRuntime.Parse(new("fixture", digest, json, null, true), initiateOnNatPort: true);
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
        Check(!host.RequiresForwarding && host.Child == "kvp-fixture-net-1" &&
            host.Connections.Contains("local_ts = 192.0.2.10/32"), "Original host tunnel changed");
        var network = Parse("192.0.2.0/24", "198.51.100.0/24");
        Check(network.RequiresForwarding && network.Connections.Contains("local_ts = 192.0.2.0/24") &&
            network.Connections.Contains("remote_ts = 198.51.100.0/24"), "Network selectors were narrowed");
        Reject("192.0.2.10/24", "198.51.100.0/24", "windows_ipsec_selector_invalid");
        Reject("192.0.2.0/24", "192.0.2.128/25", "windows_ipsec_selectors_overlap");
        Reject("0.0.0.0/0", "198.51.100.0/24", "windows_ipsec_selector_invalid");

        string Sa(string local) => $"""
            kvp-fixture: #1, ESTABLISHED, IKEv1, example
              kvp-fixture-net-1: #1, reqid 100, INSTALLED, TUNNEL-in-UDP, ESP
                local  {local}
                remote 198.51.100.0/24
            """;
        Check(WindowsLocalIpsecRuntime.Observe(Sa("192.0.2.0/24"), network, true) == "established",
            "Exact subnet not observed as established");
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
        Console.WriteLine("Windows IPsec subnet fixtures passed");
    }
}
