using System.Net;
using System.Security.Authentication;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;
using Kermaria.ManagedAdapters;

internal static class WssProfileTests
{
    static void Check(bool value, [System.Runtime.CompilerServices.CallerLineNumber] int line = 0) { if (!value) throw new Exception($"Contrat profil WSS violé à la ligne {line}"); }
    static void Reject(Action action)
    {
        try { action(); } catch (Exception e) when (e is InvalidDataException or AuthenticationException or UnauthorizedAccessException) { return; }
        throw new Exception("Profil ou autorisation incohérent accepté");
    }
    internal static async Task Run()
    {
        var legacy = new L3ActiveProfile("lab-profile", "LAB_ONLY", "020000000001", "020000000002", "192.0.2.1", "192.0.2.2", 1, 10, 1, "LAB_ONLY", "192.0.2.3", "192.0.2.4", 4433, "vpn.example", "lab", "hub", new string('A', 64), new string('B', 64));
        Check(InstalledPolicy.Hash(legacy) == "72265E0923A147E3AAC9585BBE1C4CD0F558661AC3F4D071E7DC740A15AD5ED8");
        Check(!JsonSerializer.Serialize(legacy).Contains("WssEndpoint"));
        Check(InstalledPolicy.Hash(legacy with { HttpProxy = new("10.88.0.99", 8080) }) == "51D1AB1E74A8490874B83D2FA6502AE454484F0DE75E0566A042A9BF52EEA25A");
        Check(JsonSerializer.Deserialize<L3ActiveProfile>(JsonSerializer.Serialize(legacy))!.WssEndpoint is null);
        Check(WssDataTransport.ProfileEndpoint(legacy with { Protocol = VpnProtocols.WireGuard, TransportRemotePort = 51820 }) is null);
        var profile = legacy with { WssEndpoint = new Uri("wss://vpn.example/kermaria/data/v1"), TlsEndpoints = [new("10.80.0.1", 443), new("10.80.0.2", 443)] };
        Check(WssDataTransport.ProfileEndpoint(profile) == profile.WssEndpoint);
        Check(JsonSerializer.Deserialize<L3ActiveProfile>(JsonSerializer.Serialize(profile))!.WssEndpoint == profile.WssEndpoint);
        Check(InstalledPolicy.Hash(profile) != InstalledPolicy.Hash(profile with { WssEndpoint = null }));
        Reject(() => WssDataTransport.ProfileEndpoint(profile with { TlsEndpoints = null }));
        Reject(() => WssDataTransport.ProfileEndpoint(profile with { TlsEndpoints = [] }));
        Reject(() => WssDataTransport.ProfileEndpoint(profile with { TlsEndpoints = [new("10.80.0.1", 8443)] }));
        Reject(() => WssDataTransport.ProfileEndpoint(profile with { TlsEndpoints = [new("10.80.0.1", 443), new("10.80.0.2", 8443)] }));
        Reject(() => WssDataTransport.ProfileEndpoint(profile with { Protocol = VpnProtocols.WireGuard }));
        Reject(() => WssDataTransport.RequireFresh(profile.WssEndpoint, null));
        var policy = new PolicyDecision(true, InstalledPolicy.Hash(profile with { WssEndpoint = null }), "fixture", DateTimeOffset.UtcNow);
        Reject(() => InstalledPolicy.RequireDecision(profile, policy, policy.CheckedAt));
        var proxy = ActiveHttpProxy.ForProfile(new("10.88.0.99", 8080), IPAddress.Parse(profile.LocalIp), IPAddress.Parse(profile.PeerIp))!;
        var proxied = profile with { HttpProxy = new("10.88.0.99", 8080) };
        var network = new NetworkSettings(AddressMode.Assigned, ["10.9.0.2/30"], ["10.88.0.96/28"], []);
        Check(ManagedWintunSessions.CarriesTransport(network, profile with { LocalIp = "10.9.0.2" }, proxied));
        // Constructor only, no trust or CRL IO. Delegates below are test doubles.
        var fresh = new CandidateVpnRevocation(new("fixture", "fixture", new string('A',64), "http://fixture.invalid/crl", "unused"));
        int tcpCalls = 0, wssCalls = 0;
        Task<ActiveTlsPath> Tcp(ActiveTlsPath path, CancellationToken _) { tcpCalls++; return Task.FromResult(path); }
        Reject(() => WssDataTransport.SelectAsync(profile, null, proxy, Tcp,
            (_, _, _) => throw new Exception("Ne doit pas commencer"), CancellationToken.None));
        for (int reconnect = 0; reconnect < 2; reconnect++)
        {
            wssCalls = 0;
            var selected = await WssDataTransport.SelectAsync(profile, fresh, proxy, Tcp, (uri, path, _) =>
            {
                wssCalls++; Check(uri == profile.WssEndpoint && path.Physical.Equals(proxy.Endpoint));
                return wssCalls == 1 ? Task.FromException<ActiveTlsPath>(new ActiveConnectivityException("fixture", new IOException())) : Task.FromResult(path);
            }, CancellationToken.None);
            Check(wssCalls == 2 && tcpCalls == 0 && selected.Target.Address.Equals(IPAddress.Parse("10.80.0.2")));
            Check(selected.RouteExclusion.Equals(proxy.Endpoint.Address));
        }
        foreach (var error in new Exception[] { new AuthenticationException("403"), new AuthenticationException("407"), new TimeoutException("CONNECT"), new InvalidDataException("subprotocol") })
        {
            wssCalls = 0;
            try
            {
                await WssDataTransport.SelectAsync(profile, fresh, proxy, Tcp, (_, _, _) => { wssCalls++; return Task.FromException<ActiveTlsPath>(error); }, CancellationToken.None);
                throw new Exception("Échec WSS ignoré");
            }
            catch (Exception actual) when (ReferenceEquals(actual, error)) { Check(wssCalls == 1 && tcpCalls == 0); }
        }
        await WssDataTransport.SelectAsync(legacy with { TransportRemotePort = 9443 }, null, null, Tcp, (_, _, _) => throw new Exception("WSS non demandé"), CancellationToken.None);
        Check(tcpCalls == 1);
        Check(WssDataTransport.IsConnectivityFailure(new System.Net.WebSockets.WebSocketException("wrapper", new HttpRequestException("wrapper", new ActiveConnectivityException("TCP", new IOException())))));
        Check(!WssDataTransport.IsConnectivityFailure(new AuthenticationException("TLS", new ActiveConnectivityException("TCP", new IOException()))));
        Check(!WssDataTransport.IsConnectivityFailure(new HttpRequestException("wrapper", new AuthenticationException("TLS"))));
        Check(VpnProtocols.TransportMatches(VpnProtocols.Kermaria, "wss_data"));
        Check(!VpnProtocols.TransportMatches(VpnProtocols.WireGuard, "wss_data"));
        Check(!VpnProtocols.TransportMatches(VpnProtocols.Kermaria, "wss_management"));
        // Contract fixture, not OS session evidence.
        var status = new ActiveSessionStatus("p", VpnProtocols.Kermaria, "org", "hub", null);
        Check(status.Read("Connected").State == "Unverified");
        status.Observe(new(VpnProtocols.Kermaria, "wss_data", "p", "org", "hub", 1, Guid.NewGuid().ToString(), "10.9.0.2", [], [], [], null, null, null, null, null, "TEST_DOUBLE"));
        Check(status.Read("Connected").Observation?.Transport == "wss_data");
        var reply = new Kermaria.L3Active.Client.Response(1, "ACTIVE_CANDIDATE", "Connected", "accepted", null, Transport: "wss_data");
        Check(Kermaria.L3Active.Client.ActiveProtocol.Parse(JsonSerializer.Serialize(reply), "Status").Transport == "wss_data");
        Reject(() => Kermaria.L3Active.Client.ActiveProtocol.Parse(JsonSerializer.Serialize(reply with { State = "Idle" }), "Status"));
        Reject(() => Kermaria.L3Active.Client.ActiveProtocol.Parse(JsonSerializer.Serialize(reply with { Transport = "wss_management" }), "Status"));
        Console.WriteLine("PASS: WSS profile/hash/fresh/proxy exclusions/selection without TCP fallback/typed status and WPF parser (local contract fixtures)");
    }
}
