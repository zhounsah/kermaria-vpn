internal static class NativeWindowsAuthorizationTests
{
    internal static void Run()
    {
        static void Require(bool value, string message) { if (!value) throw new Exception(message); }
        static void Denied(Action action) { try { action(); } catch (MachineAuthorizationDeniedException) { return; } throw new Exception("Admission native acceptee a tort"); }
        string root = Path.Combine(Path.GetTempPath(), "kvp-native-policy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        const string user = "S-1-5-21-111-222-333-1001", computer = "S-1-5-21-111-222-333-1002", group = "S-1-5-21-111-222-333-1003";
        string certificate = new('A', 64), otherCertificate = new('B', 64), reason = new('C', 64);
        var now = DateTimeOffset.UtcNow;
        var admin = new Principal("admin", "admin", "org-one");
        var peer = new NetworkPeerBinding("client-one", certificate, otherCertificate, "10.42.0.1", "10.42.0.2",
            "020000000001", "020000000002", "hub-one", 1, 2, 10, computer, [user]);
        var bindings = new NetworkBindings("kermaria-network-bindings-v1", "org-one", [peer], group);
        try
        {
            using var store = new NetworkAccessStore(root, "org-one", _ => { }, _ => { });
            NativeWindowsAccess Resolve(NetworkBindings? b = null, string protocol = "wireguard", string? sid = user,
                string? package = "Kerberos", string? cert = null, bool authenticated = true, bool system = false,
                Func<string, string, bool>? groupCheck = null, string organization = "org-one") =>
                NativeWindowsAuthorization.ResolveCore(authenticated, system, package, sid, organization,
                    b ?? bindings, store, "client-one", cert ?? certificate, protocol, now,
                    groupCheck ?? ((c, g) => c == computer && g == group));
            Denied(() => Resolve());
            var initial = new NetworkAccessConfiguration(0,
                [new("servers", "Serveurs", 100, "192.168.100.0/24"), new("clients", "Clients", 240, "192.168.240.0/24")],
                [new("servers-only", "Serveurs uniquement", false, ["servers"])],
                [new("client-one", certificate, "servers-only")]);
            var configuration = store.Put(admin, Guid.NewGuid(), reason, initial, now).Configuration;
            foreach (string protocol in new[] { "ikev2", "l2tp_ipsec", "wireguard" })
            {
                var resolved = Resolve(protocol: protocol);
                Require(resolved.Organization == "org-one" && resolved.Hub == "hub-one" && resolved.SubjectSid == user &&
                    resolved.Protocol == protocol && resolved.PolicyRevision == configuration.Revision &&
                    resolved.AllowedPrefixes.SequenceEqual(["192.168.100.0/24"]), "Droits natifs elargis ou mal lies");
            }
            Denied(() => Resolve(package: "NTLM"));
            Denied(() => Resolve(package: "Negotiate"));
            Denied(() => Resolve(authenticated: false));
            Denied(() => Resolve(system: true));
            Denied(() => Resolve(sid: null));
            Denied(() => Resolve(sid: computer));
            Denied(() => Resolve(cert: otherCertificate));
            Denied(() => Resolve(protocol: "auto"));
            Denied(() => Resolve(organization: "org-other"));
            Denied(() => Resolve(groupCheck: (_, _) => false));
            Denied(() => Resolve(groupCheck: (_, _) => throw new IOException("directory unavailable")));
            Denied(() => Resolve(b: bindings with { Peers = [peer with { AllowedWindowsUserSids = null }] }));
            Denied(() => Resolve(b: bindings with { Peers = [peer, peer] }));
            store.Put(admin, Guid.NewGuid(), reason, configuration with { Assignments = [] }, now);
            Denied(() => Resolve());
            Console.WriteLine("PASS : politique native Kerberos, correlation certificat/hub et droits existants ; ni preuve mTLS ni backend reseau testes");
        }
        finally
        {
            string target = Path.GetFullPath(root), parent = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!target.StartsWith(parent, StringComparison.OrdinalIgnoreCase) || !Path.GetFileName(target).StartsWith("kvp-native-policy-", StringComparison.Ordinal))
                throw new InvalidOperationException("Nettoyage temporaire hors perimetre");
            Directory.Delete(target, true);
        }
    }
}
